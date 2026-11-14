// Copyright (c) 2021, The Oxen Project
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list
//    of conditions and the following disclaimer in the documentation and/or other
//    materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors may be
//    used to endorse or promote products derived from this software without specific
//    prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

#include "rewards_db.h"

#include <SQLiteCpp/Savepoint.h>
#include <blockchain_db/history.h>
#include <common/formattable.h>
#include <common/guts.h>
#include <cryptonote_basic/hardfork.h>
#include <cryptonote_config.h>
#include <cryptonote_core/blockchain.h>
#include <cryptonote_core/cryptonote_tx_utils.h>
#include <cryptonote_core/sesh_transition/sesh_transition.h>
#include <fmt/core.h>
#include <sodium.h>
#include <sqlite3.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <type_traits>
#include <variant>

#include "common/uint128_format.h"
#include "crypto/int-util.h"
#include "cryptonote_basic/cryptonote_basic.h"
#include "oxen_economy.h"
#include "reward_weights.h"
#include "snapshots.h"

namespace {

auto logcat = oxen::log::Cat("blockchain.db.rewards");

// Helper for putting addresses in log statements: this does the actual conversion to string on
// demand, so that this can be cheaply used in debug log statements to avoid the expensive stringify
// when not needed.
struct log_addr {
    const eth::address* eth = nullptr;
    const cryptonote::account_public_address* oxen = nullptr;
    cryptonote::network_type nettype = cryptonote::network_type::UNDEFINED;
    mutable std::optional<std::string> cache;

    log_addr(
            const std::variant<eth::address, cryptonote::account_public_address>& a,
            cryptonote::network_type nettype) :
            eth{std::get_if<eth::address>(&a)},
            oxen{std::get_if<cryptonote::account_public_address>(&a)},
            nettype{nettype} {}
    explicit log_addr(const eth::address& a) : eth{&a} {}
    explicit log_addr(
            const cryptonote::account_public_address& a, cryptonote::network_type nettype) :
            oxen{&a}, nettype{nettype} {}

    const std::string& to_string() const {
        if (!cache)
            cache = eth ? "{}"_format(*eth) : get_account_address_as_str(nettype, 0, *oxen);
        return *cache;
    }
};

}  // namespace

template <>
inline constexpr bool formattable::via_to_string<log_addr> = true;

namespace cryptonote {

using namespace fmt::literals;
using db::as_i64;
using db::as_u64;
using db::CREATE_PROPERTIES;
using session::sqlite::blob;
using session::sqlite::blob_guts;
using session::sqlite::Connection;
using tools::span_guts;

// For a write that belongs in `active_tx` if given one, or else in a transaction of its own:
// returns that new transaction (for the caller to commit), or nullopt when given one.
static std::optional<SQLite::Transaction> own_tx(Connection& conn, SQLite::Transaction* active_tx) {
    if (active_tx) {
        assert(!sqlite3_get_autocommit(conn.sql.getHandle()));
        return std::nullopt;
    }
    return std::make_optional<SQLite::Transaction>(
            conn.sql, SQLite::TransactionBehavior::IMMEDIATE);
}

// For a write that reports failure rather than throwing, so whose caller won't abandon its
// transaction when it fails: inside `active_tx` this is a savepoint, so that the failure doesn't
// leave partial writes for that transaction to commit.
class atomic_write {
    std::optional<SQLite::Transaction> tx;
    std::optional<SQLite::Savepoint> savepoint;

  public:
    atomic_write(Connection& conn, SQLite::Transaction* active_tx, const std::string& name) :
            tx{own_tx(conn, active_tx)} {
        if (active_tx)
            savepoint.emplace(conn.sql, name);
    }

    void commit() {
        if (tx)
            tx->commit();
        else
            savepoint->release();
    }
};

static rewards_address address_from_blob(std::span<const std::byte> b) {
    if (b.size() == sizeof(eth::address))
        return tools::make_from_guts<eth::address>(b);
    if (b.size() == sizeof(account_public_address))
        return tools::make_from_guts<account_public_address>(b);
    throw std::runtime_error{"Invalid {}-byte address in the stored rewards"_format(b.size())};
}

static std::span<const unsigned char> address_bytes(const rewards_address& a) {
    return std::visit(
            [](const auto& addr) -> std::span<const unsigned char> { return span_guts(addr); }, a);
}

// A lifetime value as the signed 64-bit integer that reward_money uses, which every SESH amount
// fits in.
static int64_t as_db_int(const oxen::uint128& v) {
    if (v.hi() != 0 || v.lo() > static_cast<uint64_t>(std::numeric_limits<int64_t>::max()))
        throw std::logic_error{
                "Internal error: rewards value {} doesn't fit in a signed 64-bit integer"_format(
                        v)};
    return static_cast<int64_t>(v.lo());
}

// A value of a version 1 table (whose amounts are integers) as a lifetime value; those never hold
// a negative one.
static oxen::uint128 from_v1_int(int64_t v, std::string_view table, std::string_view column) {
    if (v < 0)
        throw std::runtime_error{
                "Unable to convert the rewards tables: {}.{} holds a negative value ({})"_format(
                        table, column, v)};
    return static_cast<uint64_t>(v);
}

// A stored amount (see oxen::to_be_minimal) from `column` of `table`.
static oxen::uint128 stored_amount(
        std::span<const std::byte> blob, std::string_view table, std::string_view column) {
    if (auto v = oxen::from_be_minimal(blob))
        return *v;
    throw std::runtime_error{"Invalid stored amount in {}.{}: a {}-byte blob{}"_format(
            table, column, blob.size(), blob.size() <= 16 ? " with a leading zero byte" : "")};
}

// The id of `addr` in the addresses table, which gets it if it hasn't one yet.  (Ids are only ever
// added: one left behind by a rewind is harmless.)
template <typename Byte, size_t N>
static int64_t address_id(Connection& conn, std::span<const Byte, N> addr) {
    if (auto id = conn.prepared_maybe_get<int64_t>(
                "SELECT id FROM addresses WHERE address = ?", addr))
        return *id;
    return conn.prepared_get<int64_t>(
            "INSERT INTO addresses (address) VALUES (?) RETURNING id", addr);
}

// `amount` (the `what` of `addr` in `currency`), which can't be negative, as a lifetime value: a
// negative one (only possible through a bug elsewhere) is logged and counts as 0.
static oxen::uint128 nonnegative_amount(
        int64_t amount,
        std::string_view what,
        const rewards_address& addr,
        currency_index currency,
        network_type nettype) {
    if (amount >= 0)
        return static_cast<uint64_t>(amount);
    log::error(
            logcat,
            "Internal error: {} of {} in currency {} is negative ({}); counting it as 0",
            what,
            log_addr{addr, nettype},
            currency,
            amount);
    return 0;
}

// The version of the rewards tables, as the rewards_schema_version property holds it.  The tables
// from before it was recorded (with an `amount` column, and integer amounts) are version 1.
constexpr int REWARDS_SCHEMA_VERSION = 2;

static void upgrade_legacy_tables(Connection& conn, const network_type& nettype);
static void create_v1_schema(Connection& conn);
static void migrate_legacy_tables(Connection& conn);
static std::optional<int> get_schema_version(Connection& conn);
static void migrate_v1_tables(Connection& conn, network_type nettype);
static void create_schema(Connection& conn, network_type nettype);

RewardsDB::RewardsDB(network_type nettype, session::sqlite::Database& db) :
        db{db}, nettype{nettype} {
    log::trace(logcat, "RewardsDB::{}", __func__);

    auto conn = db.conn();
    SQLite::Transaction tx{conn.sql, SQLite::TransactionBehavior::IMMEDIATE};
    conn.sql.exec(CREATE_PROPERTIES);
    // Each older layout is brought up to the next: the legacy tables to version 1, and version 1 to
    // the current one.
    if (conn.table_exists("batched_payments_accrued")) {
        upgrade_legacy_tables(conn, this->nettype);
        create_v1_schema(conn);
        migrate_legacy_tables(conn);
    }
    if (auto version = get_schema_version(conn); version > REWARDS_SCHEMA_VERSION)
        throw std::runtime_error{
                "The rewards tables are of a newer version ({}) than this version of oxend "
                "supports ({})"_format(*version, REWARDS_SCHEMA_VERSION)};
    else if (!version && conn.table_exists("rewards_snapshots"))
        migrate_v1_tables(conn, this->nettype);
    create_schema(conn, this->nettype);

    auto newest = conn.prepared_get<std::optional<int64_t>>(
            "SELECT MAX(height) FROM rewards_snapshot_heights");
    load_stored(conn, newest ? as_u64(*newest) : 0);
    tx.commit();

    log::info(
            globallogcat,
            "Rewards of {} addresses ({} delayed payments pending) loaded @ height: {}",
            lifetime.snapshot_rows(height).size() + oxen.snapshot_rows(height).size(),
            delayed.size(),
            height);
}

// The current tables.  Amounts are minimal-length big-endian blobs (see oxen::to_be_minimal); the
// addresses of the lifetime rows and delayed payments are ids in `addresses`, which are local to
// this database.
constexpr auto CREATE_REWARDS_TABLES = R"(
CREATE TABLE IF NOT EXISTS currencies (
  id      INTEGER PRIMARY KEY,  -- 0 = SESH, 1 = FOLD, any others from 2
  address BLOB NOT NULL UNIQUE, -- The token's address
  height  INTEGER NOT NULL      -- The height it was added at; 0 for SESH and FOLD
) STRICT;

CREATE TABLE IF NOT EXISTS addresses (
  id      INTEGER PRIMARY KEY,
  address BLOB NOT NULL UNIQUE
) STRICT;

CREATE TABLE IF NOT EXISTS rewards_snapshot_heights (
  height INTEGER PRIMARY KEY
) STRICT;

CREATE TABLE IF NOT EXISTS rewards_snapshots (
  height                     INTEGER NOT NULL REFERENCES rewards_snapshot_heights(height) ON DELETE CASCADE,
  address                    INTEGER NOT NULL REFERENCES addresses(id) ON DELETE RESTRICT,
  currency                   INTEGER NOT NULL REFERENCES currencies(id) ON DELETE RESTRICT,
  lifetime_locked_stakes     BLOB NOT NULL,
  lifetime_unlocked_stakes   BLOB NOT NULL,
  lifetime_liquidated_stakes BLOB NOT NULL,
  lifetime_rewards           BLOB NOT NULL, -- Not including unlocked stakes
  PRIMARY KEY (height, address, currency)
) STRICT, WITHOUT ROWID;

-- The batch balances of OXEN addresses (before HF21)
CREATE TABLE IF NOT EXISTS rewards_snapshots_oxen (
  height        INTEGER NOT NULL REFERENCES rewards_snapshot_heights(height) ON DELETE CASCADE,
  address       BLOB NOT NULL,
  amount        INTEGER NOT NULL, -- Milli-atomic OXEN
  payout_offset INTEGER,
  PRIMARY KEY (height, address)
) STRICT, WITHOUT ROWID;

-- Each currency's carry: the part of its rewards that the reward split hasn't paid out yet.  Only a
-- nonzero carry has a row.
CREATE TABLE IF NOT EXISTS rewards_carry (
  height   INTEGER NOT NULL REFERENCES rewards_snapshot_heights(height) ON DELETE CASCADE,
  currency INTEGER NOT NULL REFERENCES currencies(id) ON DELETE RESTRICT,
  amount   BLOB NOT NULL,
  PRIMARY KEY (height, currency)
) STRICT, WITHOUT ROWID;

-- What each block's reward split credited to wallets in each currency, and the currency's carry
-- after it: the full history's record of every block from HF21 (see RewardsDB::block_record).
-- Only a full-history node has rows, which a rewind deletes but snapshot retention doesn't.
CREATE TABLE IF NOT EXISTS rewards_block (
  height   INTEGER NOT NULL,
  currency INTEGER NOT NULL REFERENCES currencies(id) ON DELETE RESTRICT,
  credited BLOB NOT NULL,
  carried  BLOB NOT NULL,
  PRIMARY KEY (height, currency)
) STRICT, WITHOUT ROWID;

-- The stakes returned by exits, which pay out when `payout_height` is reached
CREATE TABLE IF NOT EXISTS delayed_payments (
  address            INTEGER NOT NULL REFERENCES addresses(id) ON DELETE RESTRICT,
  currency           INTEGER NOT NULL REFERENCES currencies(id) ON DELETE RESTRICT,
  amount             BLOB    NOT NULL, -- The stake
  payout_height      INTEGER NOT NULL, -- The height that pays it out
  height             INTEGER NOT NULL, -- The height of the block that added it
  block_height       INTEGER NOT NULL, -- The L2 block of the exit event
  block_tx_index     INTEGER NOT NULL, -- The index of the event's transaction in that block
  contributor_index  INTEGER NOT NULL, -- The index of the contributor in the node's stake
  liquidation_amount BLOB    NOT NULL, -- The liquidation penalty, if any
  UNIQUE(block_height, block_tx_index, contributor_index)
) STRICT;
CREATE INDEX IF NOT EXISTS delayed_payments_height_idx ON delayed_payments(height);
CREATE INDEX IF NOT EXISTS delayed_payments_payout_height_idx ON delayed_payments(payout_height);
CREATE INDEX IF NOT EXISTS delayed_payments_address_idx ON delayed_payments(address);
)";

// Version 1's snapshot columns.  NOTE: does not include `height`!
static constexpr auto BATCHED_PAYMENTS_COLS =
        "address, amount, payout_offset, lifetime_locked_stakes, lifetime_unlocked_stakes, "
        "lifetime_liquidated_stakes, lifetime_rewards"sv;

constexpr auto CREATE_V1_REWARDS_SNAPSHOTS = R"(
CREATE TABLE IF NOT EXISTS rewards_snapshot_heights (
  height INTEGER PRIMARY KEY
) STRICT;

CREATE TABLE IF NOT EXISTS rewards_snapshots (
  height                     INTEGER NOT NULL REFERENCES rewards_snapshot_heights(height) ON DELETE CASCADE,
  address                    BLOB NOT NULL,
  amount                     INTEGER NOT NULL, -- Claimable amount (lifetime rewards and unlocked stakes)
  payout_offset              INTEGER,
  lifetime_locked_stakes     INTEGER NOT NULL,
  lifetime_unlocked_stakes   INTEGER NOT NULL,
  lifetime_liquidated_stakes INTEGER NOT NULL,
  lifetime_rewards           INTEGER NOT NULL, -- Lifetime accumulated rewards (i.e. not including unlocked stakes)
  PRIMARY KEY(height, address)
  CHECK(amount >= 0)
) STRICT, WITHOUT ROWID;
)";
static std::string CREATE_BATCHED_PAYMENTS(std::string_view table_name, bool with_height) {
    std::string result = R"(CREATE TABLE {table}(
  address                    BLOB NOT NULL,
  amount                     INTEGER NOT NULL DEFAULT 0, -- Claimable amount (lifetime rewards and unlocked stakes)
  payout_offset              INTEGER,)"_format("table"_a = table_name);

    if (with_height)
        result += R"(
  height                     INTEGER NOT NULL DEFAULT 0, -- Height at which the row was recorded)";

    result += R"(
  lifetime_locked_stakes     INTEGER NOT NULL DEFAULT 0,
  lifetime_unlocked_stakes   INTEGER NOT NULL DEFAULT 0,
  lifetime_liquidated_stakes INTEGER NOT NULL DEFAULT 0,
  lifetime_rewards           INTEGER NOT NULL DEFAULT 0, -- Lifetime accumulated rewards (i.e. not including unlocked stakes)
  PRIMARY KEY({pk})
  CHECK(amount >= 0)
) STRICT;)"_format("table"_a = table_name, "pk"_a = with_height ? "height, address" : "address");

    return result;
}

// Used in queries.
static constexpr auto DELAYED_PAYMENTS_COLS =
        "eth_address, amount, payout_height, height, block_height, block_tx_index, "
        "contributor_index, liquidation_amount"sv;
static std::string CREATE_DELAYED_PAYMENTS(std::string_view table_name) {
    return R"(
CREATE TABLE {table}(
  eth_address        BLOB    NOT NULL,
  amount             INTEGER NOT NULL,           -- Original amount the 'eth_address' staked
  payout_height      INTEGER NOT NULL,           -- Height that the payment was given to 'eth_address' and removed from this table
  height             INTEGER NOT NULL,           -- Height that the payment was added to the DB
  block_height       INTEGER NOT NULL,           -- Height that the TX with the SN exit event was mined in
  block_tx_index     INTEGER NOT NULL,           -- Index of the TX in the block at 'block_height'
  contributor_index  INTEGER NOT NULL,           -- Index of the contributor in a multi-contributor SN's stake
  liquidation_amount INTEGER NOT NULL DEFAULT 0, -- Liquidation penalty (if applicable), 0 otherwise
  UNIQUE(block_height, block_tx_index, contributor_index)
  CHECK(amount            >= 0)
  CHECK(payout_height     >= 0)
  CHECK(height            >= 0)
  CHECK(block_height      >= 0)
  CHECK(block_tx_index    >= 0)
  CHECK(contributor_index >= 0)
) STRICT;
CREATE INDEX {table}_height_idx ON {table}(height);
   )"_format("table"_a = table_name);
}

// Values of the rewards_fixup_version property for DB fixup handling:
constexpr int FIXUP_DELAYED_PAYMENT_REWARDS = 2;
// The mainnet archive database download was marked as FIXUP_DELAYED_PAYMENT_REWARDS but has wrong
// rewards from 1,860,000 on: this rescans the rewards of a sqlite archive node from before the
// first of its snapshots that fails a checksum.
constexpr int FIXUP_ARCHIVE_CHECKSUMS = 3;

constexpr int FIXUP_MAX = FIXUP_ARCHIVE_CHECKSUMS;

// The checksum (see snapshots::checksums) of the stored mainnet snapshot at `height`, or nullopt if
// there is none.
static std::optional<int64_t> snapshot_checksum(Connection& conn, int64_t height) {
    const bool pre_hf22 = get_network_version(network_type::MAINNET, height) < hf::hf22_eth_fixup;
    std::optional<int64_t> sum;
    for (auto [unlocked_blob, rewards_blob] : conn.prepared_results<blob, blob>(
                 "SELECT lifetime_unlocked_stakes, lifetime_rewards FROM rewards_snapshots"
                 " WHERE height = ? AND currency = ?",
                 height,
                 SESH_CURRENCY)) {
        constexpr auto table = "rewards_snapshots"sv;
        auto unlocked = stored_amount(unlocked_blob, table, "lifetime_unlocked_stakes");
        if (pre_hf22)
            unlocked *= BATCH_REWARD_FACTOR;
        *(sum ? &*sum : &sum.emplace()) += static_cast<int64_t>(
                (unlocked + stored_amount(rewards_blob, table, "lifetime_rewards")) %
                snapshots::CSUM_MOD);
    }
    return sum;
}

// The lowest height of snapshots::checksums whose stored snapshot fails its checksum, if any.
static std::optional<int64_t> first_failed_checksum(Connection& conn) {
    for (const auto& [height, checksum] : snapshots::checksums)
        if (auto csum = snapshot_checksum(conn, height); csum && *csum != checksum) {
            log::warning(
                    logcat,
                    "The rewards snapshot at height {} fails its checksum (db: {}, expected: {})",
                    height,
                    *csum,
                    checksum);
            return height;
        }
    return std::nullopt;
}

static std::optional<int> get_fixup_version(Connection& conn) {
    return conn.prepared_maybe_get<int>(
            "SELECT value FROM properties WHERE key = 'rewards_fixup_version'");
}

static void set_fixup_version(Connection& conn, int version) {
    conn.prepared_exec(
            "INSERT INTO properties (key, value) VALUES ('rewards_fixup_version', ?)"
            " ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            version);
}

// The legacy tables' height, as its single row
constexpr auto CREATE_BATCH_DB_HEIGHT = R"(
CREATE TABLE batch_db_height (
  id     INTEGER PRIMARY KEY CHECK (id = 1),
  height INTEGER NOT NULL
) STRICT;
)";

static void create_v1_delayed_payments_indices(Connection& conn) {
    conn.sql.exec(R"(
        CREATE INDEX IF NOT EXISTS delayed_payments_height_idx ON delayed_payments(height);
        CREATE INDEX IF NOT EXISTS delayed_payments_payout_height_idx ON delayed_payments(payout_height);
        CREATE INDEX IF NOT EXISTS delayed_payments_eth_address_idx ON delayed_payments(eth_address);
    )");
}

// Creates whatever of the version 1 tables doesn't exist yet, for the legacy tables to move into.
static void create_v1_schema(Connection& conn) {
    conn.sql.exec(CREATE_V1_REWARDS_SNAPSHOTS);
    if (!conn.table_exists("delayed_payments"))
        conn.sql.exec(CREATE_DELAYED_PAYMENTS("delayed_payments"));
    create_v1_delayed_payments_indices(conn);
}

static std::optional<int> get_schema_version(Connection& conn) {
    return conn.prepared_maybe_get<int>(
            "SELECT value FROM properties WHERE key = 'rewards_schema_version'");
}

// Creates whatever of the current tables (and their built-in rows) doesn't exist yet.
//
// The rows of delayed_payments are not deleted when they pay out, because a restore to a snapshot
// from before then needs them again; see RewardsDB for when they are.
static void create_schema(Connection& conn, network_type nettype) {
    conn.sql.exec(CREATE_REWARDS_TABLES);

    const auto& netconf = get_config(nettype);
    conn.prepared_exec(
            "INSERT INTO currencies (id, address, height) VALUES (?, ?, 0), (?, ?, 0)"
            " ON CONFLICT (id) DO NOTHING",
            SESH_CURRENCY,
            span_guts(tools::make_from_hex_guts<eth::address>(netconf.ETHEREUM_SESH_TOKEN)),
            FOLD_CURRENCY,
            span_guts(tools::make_from_hex_guts<eth::address>(netconf.ETHEREUM_FOLD_TOKEN)));

    conn.prepared_exec(
            "INSERT INTO properties (key, value) VALUES ('rewards_schema_version', ?)"
            " ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            REWARDS_SCHEMA_VERSION);
    if (!get_fixup_version(conn))
        set_fixup_version(conn, FIXUP_MAX);
}

static bool has_column(Connection& conn, std::string_view table, std::string_view column) {
    for (const auto& col : conn.get_columns(table))
        if (col.name == column)
            return true;
    return false;
}

// Brings the tables of releases before 11.7, which kept the live values in the database (in
// batched_payments_accrued, with copies of it in batched_payments_accrued_recent at every height
// and batched_payments_accrued_archive at archive heights), up to the last of their own formats,
// for migrate_legacy_tables to move into the current ones.
static void upgrade_legacy_tables(Connection& conn, const network_type& nettype) {
    bool have_offset = has_column(conn, "batched_payments_accrued", "payout_offset");

    auto& netconf = get_config(nettype);

    // The fixup version used to be kept in PRAGMA user_version, which isn't ours to use when these
    // tables share a database with other things.
    if (!get_fixup_version(conn))
        set_fixup_version(conn, conn.sql.execAndGet("PRAGMA user_version").getInt());

    // The height used to be in a batch_db_info table, which nothing kept to a single row. (Dropping
    // it drops its triggers too.)
    if (conn.table_exists("batch_db_info")) {
        conn.sql.exec(CREATE_BATCH_DB_HEIGHT);
        conn.sql.exec(R"(
INSERT INTO batch_db_height (id, height) SELECT 1, height FROM batch_db_info LIMIT 1;
DROP TABLE batch_db_info;
)");
    }

    // NOTE: Rename 'batched_payments_accrued_archive' 'archive_height' column to 'height'. This
    // unifies the height label across the batch payment, recent and archive table making querying
    // from them require less code.
    // TODO: Eventually we can remove this code (doing so will make it impossible to upgrade a
    // pre-HF20 oxend database).
    if (has_column(conn, "batched_payments_accrued_archive", "archive_height"))
        conn.sql.exec(
                "ALTER TABLE batched_payments_accrued_archive RENAME COLUMN archive_height to "
                "height;\n");

    if (!have_offset) {
        log::debug(logcat, "Adding payout_offset to batching db");

        conn.sql.exec(R"(
            ALTER TABLE batched_payments_accrued ADD COLUMN payout_offset INTEGER;
            CREATE INDEX batched_payments_accrued_payout_offset_idx ON batched_payments_accrued(payout_offset);
        )");

        constexpr auto all_addresses = "SELECT address FROM batched_payments_accrued";
        for (const auto& address : conn.prepared_results<std::string>(all_addresses)) {
            address_parse_info addr_info{};
            get_account_address_from_str(addr_info, nettype, address);
            auto offset = static_cast<int>(addr_info.address.modulus(netconf.BATCHING_INTERVAL));
            conn.prepared_exec(
                    "UPDATE batched_payments_accrued SET payout_offset = ? WHERE address = ?",
                    offset,
                    address);
        }

        auto count = conn.prepared_get<int>(
                "SELECT COUNT(*) FROM batched_payments_accrued WHERE payout_offset IS NULL");

        if (count != 0) {
            constexpr auto error =
                    "Batching db update to add offsets failed: not all addresses were converted";
            log::error(logcat, error);
            throw std::runtime_error{error};
        }
    }

    // Remove old no-longer-used tables and triggers
    conn.sql.exec(R"(
        DROP TRIGGER IF EXISTS batch_payments_prune;
        DROP TRIGGER IF EXISTS batch_payments_delete_empty;
        DROP TRIGGER IF EXISTS clear_archive;
        DROP TRIGGER IF EXISTS clear_recent;
        DROP TRIGGER IF EXISTS rollback_payment;
        DROP TRIGGER IF EXISTS delayed_payments_prune;

        DROP TABLE IF EXISTS batched_payments_raw;
        DROP VIEW  IF EXISTS batched_payments_paid;
        DROP TABLE IF EXISTS batched_payments_accrued_raw;
        DROP VIEW  IF EXISTS batched_payments_accrued_paid;

        DROP TABLE IF EXISTS delayed_payments_archive;
        DROP TABLE IF EXISTS delayed_payments_recent;
    )");

    if (!conn.table_exists("delayed_payments")) {
        log::debug(logcat, "Adding delayed_payments table to batching db");
        conn.sql.exec(CREATE_DELAYED_PAYMENTS("delayed_payments"));
    }

    // Not all of these were present if the table was created before 11.4.0:
    create_v1_delayed_payments_indices(conn);

    // NOTE: The archive table stores copies of 'batch_payments_accrued' rows at
    // intervals of 'HISTORY_ARCHIVE_INTERVAL' blocks in a rolling window of
    // 'HISTORY_ARCHIVE_KEEP_WINDOW'
    //
    // The recent table is effectively identical to the above, but because we insert and delete on
    // it for *every* height, partitioning the recent rows in a separate table makes deletions of
    // stale rows a bit faster because we can use a simple `height < x` query rather than a much
    // more complicated (and much less indexable) condition that also worries about not deleting
    // long-term archive rows.
    for (auto table : {"batched_payments_accrued_archive", "batched_payments_accrued_recent"}) {
        if (!conn.table_exists(table)) {
            log::debug(logcat, "Adding {} to batching db", table);
            conn.sql.exec(CREATE_BATCHED_PAYMENTS(table, true));
        }
    }

    // NOTE: Add new stakes fields to batch accrued table row for tracking
    {
        std::string_view tables[] = {
                "batched_payments_accrued",
                "batched_payments_accrued_archive",
                "batched_payments_accrued_recent",
        };

        std::string_view fields[] = {
                "lifetime_locked_stakes",
                "lifetime_unlocked_stakes",
                "lifetime_liquidated_stakes",
                "lifetime_rewards",
        };

        for (auto it : tables)
            for (auto field : fields)
                if (!has_column(conn, it, field))
                    conn.sql.exec("ALTER TABLE {} ADD COLUMN {} INTEGER NOT NULL DEFAULT 0;"_format(
                            it, field));
    }

    // Before 11.4.0 the state of the accrued tables was rather variable, depending on when they
    // were created and the range over which a rescan happened.
    // - they might or might not have a CHECK constraint on the non-consensus accounting fields
    //   (lifetime_locked_stakes, etc.) that could, in the presence of bugs or unexpected network
    //   events (such as purges) result in a check constraint failure in the middle of a block
    //   update, with catastrophic effects leaving the current SN state half-mutated.
    //   - the CHECK constraints are present on new 11.3.0+ installs that sync from scratch
    //   - the CHECK constraints are missing on installs that upgraded to 11.2.0, *unless*:
    //   - the CHECK constraints are present on 11.3.0+ installs that rescanned the SN state from
    //     some height before HF19.
    // - for archive/recent, they might or might not have a UNIQUE(address, height) constraint
    //   - conditions are essentially the same as the as for the CHECK constraints presence above.
    //   - in either case, these should be a PRIMARY KEY(height, address) instead (not the reversed
    //     order), so that we don't need a separate index on `height`, and because we never query
    //     these tables by address.
    // - payout_offset was NOT NULL (and no longer is) and might or might not have a default, and if
    //   present could be 0 or -1 depending on how the table was created and/or upgraded in past
    //   releases.
    // - amount might or might not have a default, and might have been declared as either INTEGER or
    //   BIGINT
    // - archive/recent have an index on `height` which is unnecessary with the above primary key
    //   and should be dropped.
    //
    // We also, starting with the 11.4 release, change various table values that never have
    // sub-atomic values (such as lifetime_unlocked_stakes) to store atomic amounts instead.
    // (amount and lifetime_rewards also become atomic values, but not here: that happens starting
    // at HF22; before HF22 they contain subatomic values that affect consensus).
    //
    // Finally, because we have to recreate anything anyway, we also convert all the addresses to
    // binary so that we don't have to parse and encode them every time we go from/to the database.
    //
    // And so here we basically look for anything that isn't our current CREATE TABLE statement and,
    // if we find it, recreate the whole thing (copying current data from old to new to avoid
    // needing a rescan).
    bool need_11_4_migration = false;
    // The most recent change we've made is to make `payout_offset` nullable, so that's what we
    // look for here for our decision of whether to migrate:
    for (const auto& col : conn.get_columns("batched_payments_accrued")) {
        if (col.name == "payout_offset"sv) {
            need_11_4_migration = col.not_null;
            break;
        }
    }
    if (need_11_4_migration) {
        // Drop the potentially referencing triggers because otherwise the DROP and/or ALTER below
        // will fail because of SQLite design limitations.
        conn.sql.exec(R"(
            DROP TRIGGER IF EXISTS make_recent;
            DROP TRIGGER IF EXISTS make_archive;
            DROP TRIGGER IF EXISTS clear_recent_and_archive;
            DROP TRIGGER IF EXISTS delayed_payments_prune;
        )");

        conn.sql.createFunction(
                "oxen_upgrade_addr_to_blob",
                1,
                true,
                const_cast<network_type*>(&nettype),
                [](sqlite3_context* ctx, int argc, sqlite3_value** argv) {
                    assert(argc == 1);
                    if (sqlite3_value_type(argv[0]) != SQLITE_TEXT) {
                        sqlite3_result_error(
                                ctx, "oxen_uint128_cast cannot be called with non-TEXT value", -1);
                        return;
                    }
                    std::string_view addr{
                            reinterpret_cast<const char*>(sqlite3_value_text(argv[0])),
                            static_cast<size_t>(sqlite3_value_bytes(argv[0]))};

                    static_assert(std::is_trivially_copyable_v<eth::address>);
                    if (addr.size() == 2 /*0x*/ + 2 * sizeof(eth::address)) {
                        if (eth::address a; tools::try_load_from_hex_guts(addr, a))
                            return sqlite3_result_blob(ctx, &a, sizeof(a), SQLITE_TRANSIENT);
                        return sqlite3_result_error(
                                ctx,
                                "Invalid value: failed to parse 42-byte input as hex ETH address",
                                -1);
                    }

                    auto nettype = *static_cast<const network_type*>(sqlite3_user_data(ctx));
                    address_parse_info info{};
                    static_assert(std::is_trivially_copyable_v<account_public_address>);
                    if (get_account_address_from_str(info, nettype, addr))
                        return sqlite3_result_blob(
                                ctx, &info.address, sizeof(info.address), SQLITE_TRANSIENT);
                    return sqlite3_result_error(
                            ctx, "Invalid value: failed to parse input as an OXEN address", -1);
                });

        for (auto table :
             {"batched_payments_accrued",
              "batched_payments_accrued_archive",
              "batched_payments_accrued_recent"}) {

            const bool is_primary = table == "batched_payments_accrued"sv;

            log::debug(logcat, "Migrating {} table", table);

            {
                SQLite::Statement no_subatomic_stakes{
                        conn.sql,
                        "SELECT COUNT(*) FROM {table} WHERE"
                        " lifetime_locked_stakes % {factor} != 0 OR"
                        " lifetime_unlocked_stakes % {factor} != 0 OR"
                        " lifetime_liquidated_stakes % {factor} != 0"_format(
                                "table"_a = table, "factor"_a = BATCH_REWARD_FACTOR)};
                if (int uhoh = session::sqlite::exec_and_get<int>(no_subatomic_stakes); uhoh > 0)
                    throw std::logic_error{
                            "Internal error: 11.4.0 transition code found {} {} rows with"
                            " unexpected sub-atomic stake values"_format(uhoh, table)};
            }

            conn.sql.exec(CREATE_BATCHED_PAYMENTS(
                    "{}_tmp"_format(table),
                    /*with_height=*/!is_primary));

            conn.sql.exec(
                    R"(
            INSERT INTO {table}_tmp
                (address, amount, payout_offset, lifetime_locked_stakes, lifetime_unlocked_stakes,
                    lifetime_liquidated_stakes, lifetime_rewards{maybe_height})
            SELECT oxen_upgrade_addr_to_blob(address),
                amount,
                CASE WHEN length(address) = 42 THEN NULL ELSE payout_offset END AS payout_offset,
                lifetime_locked_stakes / {factor},
                lifetime_unlocked_stakes / {factor},
                lifetime_liquidated_stakes / {factor},
                lifetime_rewards
                {maybe_height}
            FROM {table}
            )"_format("table"_a = table,
                      "maybe_height"_a = is_primary ? "" : ", height",
                      "factor"_a = BATCH_REWARD_FACTOR));

            conn.sql.exec(R"(
                DROP TABLE {table};
                ALTER TABLE {table}_tmp RENAME TO {table};
            )"_format("table"_a = table));
            if (is_primary)
                conn.sql.exec(
                        "CREATE INDEX IF NOT EXISTS {table}_payout_offset_idx ON "
                        "{table}(payout_offset)"
                        " WHERE payout_offset IS NOT NULL"_format("table"_a = table));

            // HF22 accounting fixup.  See cryptonote_core/service_node_fixes.cpp for details.  This
            // really belongs there, but we can't easily get there from here (in terms of available
            // objects, or linkage).  Note that these fields are only used to distinguish between
            // rewards and stakes, and don't actually award anything, but keep the accounting code
            // consistent.
            //
            // NOTE: if the above table recreation changes sometime after HF22, this should be fixed
            // to detect that and not apply the fixup again!  (There is a safeguard, below, that
            // checks and aborts the upgrade if that happens by mistake.)
            //
            int64_t fixup_height = 0;
            reward_money fixup_amount;
            std::string fixup_addr;
            switch (nettype) {
                case network_type::MAINNET:
                    fixup_height = 1852106;
                    fixup_amount = reward_money::from_coin(25000'000000000);
                    fixup_addr = "0x3ada97d64272ac01cf832e930259f078f337e5a5";
                    break;
                case network_type::TESTNET:
                    fixup_height = 790188;
                    fixup_amount = reward_money::from_coin(20000'000000000);
                    fixup_addr = "0xb0cefd61ddb88176fb972955341adc6c1d05230e";
                    break;
                default: break;
            }

            if (fixup_height) {
                auto db_h = conn.prepared_get<int64_t>(
                        "SELECT height FROM batch_db_height WHERE id = 1");
                if (is_hard_fork_at_least(nettype, hf::hf22_eth_fixup, db_h)) {
                    log::critical(
                            logcat,
                            "DB setup error: HF21 transition code attempted to run on a database "
                            "already on HF22");
                    throw std::logic_error{"HF21 transition code called on HF22 database"};
                }
                if (is_primary) {
                    if (db_h > fixup_height) {
                        // This amount should have been subtracted when processing the purge in
                        // block 1852106, but if the database didn't have this new table yet then it
                        // also had the same bug that missed this subtraction (because it was the
                        // first purge in a block with two purges, and only the last purge was being
                        // properly accounted for):
                        session::sqlite::exec_query(
                                conn.sql,
                                "UPDATE {} SET lifetime_locked_stakes = lifetime_locked_stakes - ? "
                                "WHERE address = ?"_format(table),
                                fixup_amount.to_db_atomic(),
                                fixup_addr);
                        log::debug(
                                logcat,
                                "Applied block 1852106 purge accounting fixup to {}",
                                table);
                    }
                } else {
                    session::sqlite::exec_query(
                            conn.sql,
                            "UPDATE {} SET lifetime_locked_stakes = lifetime_locked_stakes - ? "
                            "WHERE address = ? AND height >= ?"_format(table),
                            // As above, this will only run on a HF21 db.
                            fixup_amount.to_db_atomic(),
                            fixup_addr,
                            fixup_height);
                    log::debug(logcat, "Applied block 1852106 purge accounting fixup to {}", table);
                }
            }
        }

        // Finally we also replace the delayed_payments tables to use blob addresses, and to store
        // atomic amounts rather than milli-atomics as the code now expects atomics (and despite
        // being stored as milli-atomics, these values could never have subatomic components).

        // Safety check first: there should not actually be any sub-atomic values in the table.
        {
            SQLite::Statement no_subatomic_amount{
                    conn.sql,
                    "SELECT COUNT(*) FROM delayed_payments WHERE"
                    " amount % {factor} != 0 OR liquidation_amount % {factor} != 0"_format(
                            "factor"_a = BATCH_REWARD_FACTOR)};
            if (int uhoh = session::sqlite::exec_and_get<int>(no_subatomic_amount); uhoh > 0)
                throw std::logic_error{
                        "Internal error: 11.4.0 transition code found {} delayed_payments rows with"
                        " unexpected sub-atomic amounts"_format(uhoh)};
        }

        conn.sql.exec(CREATE_DELAYED_PAYMENTS("delayed_payments_tmp"));
        conn.sql.exec(
                R"(
        INSERT INTO delayed_payments_tmp
            (eth_address, amount, liquidation_amount,
                payout_height, height, block_height, block_tx_index, contributor_index)
        SELECT
            oxen_upgrade_addr_to_blob(eth_address),
            amount / {factor},
            liquidation_amount / {factor},
            payout_height, height, block_height, block_tx_index, contributor_index
        FROM delayed_payments;

        DROP TABLE delayed_payments;
        ALTER TABLE delayed_payments_tmp RENAME TO delayed_payments;

        )"_format("factor"_a = BATCH_REWARD_FACTOR));
    }

    // NOTE: Add new liquidation field to delayed payment table
    if (!has_column(conn, "delayed_payments", "liquidation_amount"))
        conn.sql.exec(
                "ALTER TABLE delayed_payments ADD COLUMN liquidation_amount INTEGER NOT NULL "
                "DEFAULT 0");
}

// Moves the (upgraded) legacy tables into the current ones: the live values become the snapshot at
// their height, the archived ones snapshots at their archive heights, and the recent ones at
// heights divisible by STATE_SNAPSHOT_INTERVAL snapshots there too (the heights that the SN list
// stores its states at, which makes them heights that both can be restored to).  The ones the
// retention rules don't keep get deleted when the next snapshot is written. The legacy tables
// aren't STRICT (and their BLOB-declared address columns have no type affinity), so they can hold
// values the current tables can't take, such as TEXT addresses, which pre-11.4.0 code stored.  This
// fails, saying which table and column hold what, rather than leaving it to SQLite's generic error
// from the copy.
static void check_legacy_types(Connection& conn) {
    // `types` are the typeof() values that the column may hold
    auto check = [&conn](std::string_view table, std::string_view column, std::string_view types) {
        if (auto bad = conn.prepared_maybe_get<std::string, int64_t>(
                    "SELECT typeof({0}), COUNT(*) FROM {1} WHERE typeof({0}) NOT IN ({2})"
                    " GROUP BY 1 LIMIT 1"_format(column, table, types)))
            throw std::runtime_error{
                    "Unable to migrate the legacy rewards table {}: its {} column holds {} {} "
                    "value(s), where only {} can be migrated"_format(
                            table, column, std::get<1>(*bad), std::get<0>(*bad), types)};
    };
    for (auto table :
         {"batched_payments_accrued"sv,
          "batched_payments_accrued_recent"sv,
          "batched_payments_accrued_archive"sv}) {
        check(table, "address", "'blob'");
        check(table, "payout_offset", "'integer', 'null'");
        for (auto column :
             {"amount",
              "lifetime_locked_stakes",
              "lifetime_unlocked_stakes",
              "lifetime_liquidated_stakes",
              "lifetime_rewards"})
            check(table, column, "'integer'");
        if (table != "batched_payments_accrued"sv)
            check(table, "height", "'integer'");
    }
    check("delayed_payments", "eth_address", "'blob'");
}

static void migrate_legacy_tables(Connection& conn) {
    check_legacy_types(conn);
    const auto h = conn.prepared_get<int64_t>("SELECT height FROM batch_db_height WHERE id = 1");

    conn.prepared_exec("INSERT INTO rewards_snapshot_heights (height) VALUES (?)", h);
    conn.prepared_exec(
            "INSERT INTO rewards_snapshots (height, {0}) SELECT ?, {0} FROM batched_payments_accrued"_format(
                    BATCHED_PAYMENTS_COLS),
            h);

    for (auto [table, condition] :
         {std::pair{"batched_payments_accrued_archive"sv, ""s},
          std::pair{
                  "batched_payments_accrued_recent"sv,
                  " AND height % {} = 0"_format(service_nodes::STATE_SNAPSHOT_INTERVAL)}}) {
        conn.prepared_exec(
                "INSERT OR IGNORE INTO rewards_snapshot_heights (height)"
                " SELECT DISTINCT height FROM {} WHERE height < ?{}"_format(table, condition),
                h);
        conn.prepared_exec(
                "INSERT OR IGNORE INTO rewards_snapshots (height, {0})"
                " SELECT height, {0} FROM {1} WHERE height < ?{2}"_format(
                        BATCHED_PAYMENTS_COLS, table, condition),
                h);
    }

    conn.prepared_exec("DELETE FROM delayed_payments WHERE height > ?", h);
    conn.sql.exec(R"(
        DROP TABLE batched_payments_accrued;
        DROP TABLE batched_payments_accrued_recent;
        DROP TABLE batched_payments_accrued_archive;
        DROP TABLE batch_db_height;
    )");

    log::info(
            globallogcat,
            "Moved the rewards into {} snapshots, the newest at height {}",
            conn.prepared_get<int>("SELECT COUNT(*) FROM rewards_snapshot_heights"),
            h);
}

// Moves the version 1 tables into the current ones: snapshot rows with a payout offset (the OXEN
// batch balances from before HF21) into rewards_snapshots_oxen, and all others into
// rewards_snapshots as SESH, without their claimable `amount` (which is derived from the lifetime
// values); the delayed payments as SESH.
static void migrate_v1_tables(Connection& conn, network_type nettype) {
    // (The old indices go first, as the new ones have the same names.)
    conn.sql.exec(R"(
        DROP INDEX IF EXISTS delayed_payments_height_idx;
        DROP INDEX IF EXISTS delayed_payments_payout_height_idx;
        DROP INDEX IF EXISTS delayed_payments_eth_address_idx;
        ALTER TABLE rewards_snapshots RENAME TO rewards_snapshots_v1;
        ALTER TABLE delayed_payments RENAME TO delayed_payments_v1;
    )");
    create_schema(conn, nettype);

    int64_t lifetime_rows = 0, oxen_rows = 0, delayed_rows = 0;
    for (auto [h, addr, offset, locked, unlocked, liquidated, rewards, amount] :
         conn.prepared_results<
                 int64_t,
                 blob,
                 std::optional<int32_t>,
                 int64_t,
                 int64_t,
                 int64_t,
                 int64_t,
                 int64_t>(
                 "SELECT height, address, payout_offset, lifetime_locked_stakes,"
                 " lifetime_unlocked_stakes, lifetime_liquidated_stakes, lifetime_rewards, amount"
                 " FROM rewards_snapshots_v1")) {
        if (offset) {
            if (locked || unlocked || liquidated || rewards)
                throw std::runtime_error{
                        "Unable to convert the rewards tables: the OXEN batch balance of a {}-byte "
                        "address at height {} has lifetime values"_format(addr.size(), h)};
            conn.prepared_exec(
                    "INSERT INTO rewards_snapshots_oxen (height, address, amount, payout_offset)"
                    " VALUES (?, ?, ?, ?)",
                    h,
                    addr,
                    amount,
                    *offset);
            oxen_rows++;
        } else {
            constexpr auto table = "rewards_snapshots"sv;
            conn.prepared_exec(
                    "INSERT INTO rewards_snapshots (height, address, currency,"
                    " lifetime_locked_stakes, lifetime_unlocked_stakes, lifetime_liquidated_stakes,"
                    " lifetime_rewards) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    h,
                    address_id(conn, addr),
                    SESH_CURRENCY,
                    oxen::to_be_minimal(from_v1_int(locked, table, "lifetime_locked_stakes"))
                            .span(),
                    oxen::to_be_minimal(from_v1_int(unlocked, table, "lifetime_unlocked_stakes"))
                            .span(),
                    oxen::to_be_minimal(
                            from_v1_int(liquidated, table, "lifetime_liquidated_stakes"))
                            .span(),
                    oxen::to_be_minimal(from_v1_int(rewards, table, "lifetime_rewards")).span());
            lifetime_rows++;
        }
    }

    for (auto [addr, amount, liquidation, payout_h, h, block_h, tx_index, contributor] :
         conn.prepared_results<blob, int64_t, int64_t, int64_t, int64_t, int64_t, int64_t, int64_t>(
                 "SELECT eth_address, amount, liquidation_amount, payout_height, height,"
                 " block_height, block_tx_index, contributor_index FROM delayed_payments_v1")) {
        constexpr auto table = "delayed_payments"sv;
        conn.prepared_exec(
                "INSERT INTO delayed_payments (address, currency, amount, liquidation_amount,"
                " payout_height, height, block_height, block_tx_index, contributor_index)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                address_id(conn, addr),
                SESH_CURRENCY,
                oxen::to_be_minimal(from_v1_int(amount, table, "amount")).span(),
                oxen::to_be_minimal(from_v1_int(liquidation, table, "liquidation_amount")).span(),
                payout_h,
                h,
                block_h,
                tx_index,
                contributor);
        delayed_rows++;
    }

    conn.sql.exec(R"(
        DROP TABLE rewards_snapshots_v1;
        DROP TABLE delayed_payments_v1;
    )");
    log::info(
            globallogcat,
            "Converted the rewards tables to version {}: {} snapshot rows, {} OXEN batch balances, "
            "{} delayed payments",
            REWARDS_SCHEMA_VERSION,
            lifetime_rows,
            oxen_rows,
            delayed_rows);
}

uint64_t RewardsDB::hf19_height() const {
    return hard_fork_begins(nettype, hf::hf19_reward_batching)
            .value_or(std::numeric_limits<uint64_t>::max());
}

static bool have_stored_snapshot(Connection& conn, uint64_t height) {
    return conn.prepared_get<int>(
            "SELECT EXISTS(SELECT 1 FROM rewards_snapshot_heights WHERE height = ?)",
            as_i64(height));
}

// The currencies of the `currencies` table, by index (which is consecutive from 0).
static std::vector<RewardsDB::currency_row> load_currencies(Connection& conn) {
    std::vector<RewardsDB::currency_row> result;
    for (auto [id, address, height] :
         conn.prepared_results<int64_t, blob_guts<eth::address>, int64_t>(
                 "SELECT id, address, height FROM currencies ORDER BY id")) {
        if (id != static_cast<int64_t>(result.size()))
            throw std::runtime_error{
                    "Invalid currencies table: no currency {}"_format(result.size())};
        result.push_back({address, as_u64(height)});
    }
    return result;
}

void RewardsDB::load_stored(Connection& conn, uint64_t new_height) {
    conn.prepared_exec("DELETE FROM rewards_snapshot_heights WHERE height > ?", as_i64(new_height));
    conn.prepared_exec("DELETE FROM delayed_payments WHERE height > ?", as_i64(new_height));
    conn.prepared_exec("DELETE FROM rewards_block WHERE height > ?", as_i64(new_height));
    conn.prepared_exec("DELETE FROM currencies WHERE height > ?", as_i64(new_height));
    auto currencies_loaded = load_currencies(conn);

    lifetime_rows lifetime_loaded;
    for (auto [addr, currency, locked, unlocked, liquidated, rewards] :
         conn.prepared_results<blob, int64_t, blob, blob, blob, blob>(
                 "SELECT a.address, s.currency, s.lifetime_locked_stakes,"
                 " s.lifetime_unlocked_stakes, s.lifetime_liquidated_stakes, s.lifetime_rewards"
                 " FROM rewards_snapshots s JOIN addresses a ON a.id = s.address"
                 " WHERE s.height = ?",
                 as_i64(new_height))) {
        constexpr auto table = "rewards_snapshots"sv;
        lifetime_loaded.emplace_back(
                lifetime_key{address_from_blob(addr), static_cast<currency_index>(currency)},
                lifetime_row{
                        .lifetime_locked_stakes =
                                stored_amount(locked, table, "lifetime_locked_stakes"),
                        .lifetime_unlocked_stakes =
                                stored_amount(unlocked, table, "lifetime_unlocked_stakes"),
                        .lifetime_liquidated_stakes =
                                stored_amount(liquidated, table, "lifetime_liquidated_stakes"),
                        .lifetime_rewards = stored_amount(rewards, table, "lifetime_rewards")});
    }

    oxen_rows oxen_loaded;
    for (auto [addr, amount, offset] : conn.prepared_results<blob, int64_t, std::optional<int32_t>>(
                 "SELECT address, amount, payout_offset FROM rewards_snapshots_oxen"
                 " WHERE height = ?",
                 as_i64(new_height))) {
        if (!offset)
            throw std::runtime_error{
                    "Invalid stored OXEN batch balance at height {}: it has no payout_offset"_format(
                            new_height)};
        oxen_loaded.emplace_back(
                address_from_blob(addr), oxen_row{.amount = amount, .payout_offset = *offset});
    }

    carry_history::rows carry_loaded;
    for (auto [currency, amount] : conn.prepared_results<int64_t, blob>(
                 "SELECT currency, amount FROM rewards_carry WHERE height = ?",
                 as_i64(new_height))) {
        auto value = stored_amount(amount, "rewards_carry", "amount");
        if (value == 0)
            throw std::runtime_error{
                    "Invalid stored carry of currency {} at height {}: a zero carry has no row"_format(
                            currency, new_height)};
        carry_loaded.emplace_back(static_cast<currency_index>(currency), value);
    }

    std::vector<delayed_payment> pending_payments;
    for (auto [addr, currency, amount, liquidation, payout_h, h, block_h, tx_index, contributor] :
         conn.prepared_results<
                 blob_guts<eth::address>,
                 int64_t,
                 blob,
                 blob,
                 int64_t,
                 int64_t,
                 int64_t,
                 int64_t,
                 int64_t>(
                 "SELECT a.address, d.currency, d.amount, d.liquidation_amount, d.payout_height,"
                 " d.height, d.block_height, d.block_tx_index, d.contributor_index"
                 " FROM delayed_payments d JOIN addresses a ON a.id = d.address"
                 " WHERE d.payout_height > ?",
                 as_i64(new_height))) {
        constexpr auto table = "delayed_payments"sv;
        pending_payments.push_back(
                {.addr = addr,
                 .currency = static_cast<currency_index>(currency),
                 .amount = stored_amount(amount, table, "amount"),
                 .liquidation = stored_amount(liquidation, table, "liquidation_amount"),
                 .payout_height = as_u64(payout_h),
                 .height = as_u64(h),
                 .block_height = static_cast<uint32_t>(block_h),
                 .block_tx_index = static_cast<uint32_t>(tx_index),
                 .contributor_index = static_cast<uint32_t>(contributor)});
    }

    pending.reset();
    std::unique_lock lock{mutex};
    lifetime.reset(new_height, lifetime_loaded);
    oxen.reset(new_height, oxen_loaded);
    carry.reset(new_height, carry_loaded);
    // A snapshot doesn't have what its own block credited
    credits.reset(new_height, {});
    credited_from = new_height + 1;
    delayed = std::move(pending_payments);
    currencies = std::move(currencies_loaded);
    height = new_height;
}

void RewardsDB::reset_database(uint64_t height, SQLite::Transaction* active_tx) {
    log::trace(logcat, "RewardsDB::{}", __func__);

    auto conn = db.conn();
    auto transaction = own_tx(conn, active_tx);
    reset_to(conn, height);
    if (transaction)
        transaction->commit();
    log::debug(logcat, "Database reset complete");
}

void RewardsDB::reset_to(Connection& conn, uint64_t new_height) {
    conn.sql.exec(R"(
        DELETE FROM rewards_snapshot_heights;
        DELETE FROM delayed_payments;
        DELETE FROM rewards_block;
    )");
    load_stored(conn, new_height);
}

bool RewardsDB::can_restore(uint64_t h) const {
    if (lifetime.contains(h) || h < hf19_height())
        return true;
    auto conn = db.conn();
    return have_stored_snapshot(conn, h);
}

void RewardsDB::blockchain_detached(uint64_t new_height, SQLite::Transaction* active_tx) {
    auto conn = db.conn();
    auto transaction = own_tx(conn, active_tx);
    const uint64_t prev_height = height;

    std::string_view from;
    if (lifetime.contains(new_height)) {
        conn.prepared_exec(
                "DELETE FROM rewards_snapshot_heights WHERE height > ?", as_i64(new_height));
        conn.prepared_exec("DELETE FROM delayed_payments WHERE height > ?", as_i64(new_height));
        conn.prepared_exec("DELETE FROM rewards_block WHERE height > ?", as_i64(new_height));
        conn.prepared_exec("DELETE FROM currencies WHERE height > ?", as_i64(new_height));
        pending.reset();
        std::unique_lock lock{mutex};
        lifetime.rewind(new_height);
        oxen.rewind(new_height);
        carry.rewind(new_height);
        credits.rewind(new_height);
        std::erase_if(delayed, [new_height](const auto& d) { return d.height > new_height; });
        std::erase_if(currencies, [new_height](const auto& c) { return c.height > new_height; });
        height = new_height;
        from = "memory";
    } else if (have_stored_snapshot(conn, new_height)) {
        load_stored(conn, new_height);
        from = "stored snapshot";
    } else if (new_height < hf19_height()) {
        load_stored(conn, new_height);
        from = "pre-HF19 empty state";
    } else {
        throw std::logic_error{
                "Internal error: rewards cannot be restored to height {}"_format(new_height)};
    }

    if (transaction)
        transaction->commit();

    log::debug(
            logcat,
            "Rewards detached from height {} to {} (from {})",
            prev_height,
            new_height,
            from);
}

void RewardsDB::discard_pending() {
    pending.reset();
}

void RewardsDB::copy_state_from(const RewardsDB& other) {
    std::shared_lock other_lock{other.mutex};
    std::unique_lock lock{mutex};
    lifetime = other.lifetime;
    oxen = other.oxen;
    carry = other.carry;
    credits = other.credits;
    credited_from = other.credited_from;
    delayed = other.delayed;
    currencies = other.currencies;
    height = other.height;
    pending.reset();
}

std::vector<RewardsDB::block_reward_record> RewardsDB::record_in_memory(uint64_t h) const {
    std::vector<block_reward_record> record;
    // Before HF23 only SESH pays, and never carries
    const size_t count = is_hard_fork_at_least(nettype, feature::WEIGHTED_REWARD_SPLIT, h)
                               ? static_cast<size_t>(std::ranges::count_if(
                                         currencies, [h](const auto& c) { return c.height <= h; }))
                               : 1;
    for (currency_index c = 0; c < count; c++)
        record.push_back(
                {.currency = c,
                 .credited = credits.lookup(c, h).row.value_or(oxen::uint128{}),
                 .carried = carry.lookup(c, h).row.value_or(oxen::uint128{})});
    return record;
}

std::optional<std::vector<RewardsDB::block_reward_record>> RewardsDB::block_record(
        uint64_t h) const {
    if (!is_hard_fork_at_least(nettype, hf::hf21_eth, h))
        return std::nullopt;
    {
        std::shared_lock lock{mutex};
        if (h >= credited_from && credits.contains(h))
            return record_in_memory(h);
    }
    if (!full_history)
        return std::nullopt;
    std::vector<block_reward_record> record;
    auto conn = db.conn();
    for (auto [currency, credited_blob, carried_blob] : conn.prepared_results<int64_t, blob, blob>(
                 "SELECT currency, credited, carried FROM rewards_block WHERE height = ?"
                 " ORDER BY currency",
                 as_i64(h)))
        record.push_back(
                {.currency = static_cast<currency_index>(currency),
                 .credited = stored_amount(credited_blob, "rewards_block", "credited"),
                 .carried = stored_amount(carried_blob, "rewards_block", "carried")});
    if (record.empty())
        return std::nullopt;
    return record;
}

size_t RewardsDB::currency_count() const {
    std::shared_lock lock{mutex};
    return currencies.size();
}

std::vector<eth::address> RewardsDB::currency_tokens() const {
    std::shared_lock lock{mutex};
    std::vector<eth::address> tokens;
    tokens.reserve(currencies.size());
    for (const auto& c : currencies)
        tokens.push_back(c.token);
    return tokens;
}

// The row at the current height, which (as the values every block builds on) must be known.
template <typename History, typename Key>
static auto current_row(const History& history, const Key& key, uint64_t height) {
    auto r = history.lookup(key, height);
    if (!r.known)
        throw std::logic_error{
                "Internal error: the rewards at the current height {} are unknown"_format(height)};
    return std::move(r.row);
}

std::optional<lifetime_row> RewardsDB::pending_lookup(const lifetime_key& key) const {
    if (pending)
        if (auto it = pending->lifetime.find(key); it != pending->lifetime.end())
            return it->second;
    return current_row(lifetime, key, height);
}

std::optional<oxen_row> RewardsDB::pending_lookup(const rewards_address& addr) const {
    if (pending)
        if (auto it = pending->oxen.find(addr); it != pending->oxen.end())
            return it->second;
    return current_row(oxen, addr, height);
}

RewardsDB::address_rows RewardsDB::pending_rows(const rewards_address& addr) const {
    return {pending_lookup(lifetime_key{addr, SESH_CURRENCY}), pending_lookup(addr)};
}

lifetime_row& RewardsDB::pending_row(const lifetime_key& key) {
    if (!pending)
        pending.emplace();
    auto [it, inserted] = pending->lifetime.try_emplace(key);
    if (inserted)
        it->second = current_row(lifetime, key, height);
    if (!it->second)
        it->second.emplace();
    return *it->second;
}

oxen_row& RewardsDB::pending_row(const rewards_address& addr, int32_t payout_offset) {
    if (!pending)
        pending.emplace();
    auto [it, inserted] = pending->oxen.try_emplace(addr);
    if (inserted)
        it->second = current_row(oxen, addr, height);
    if (!it->second)
        it->second.emplace().payout_offset = payout_offset;
    return *it->second;
}

oxen::uint128 RewardsDB::pending_carry(currency_index currency) const {
    if (pending)
        if (auto it = pending->carry.find(currency); it != pending->carry.end())
            return it->second.value_or(oxen::uint128{});
    return current_row(carry, currency, height).value_or(oxen::uint128{});
}

void RewardsDB::set_pending_carry(currency_index currency, const oxen::uint128& amount) {
    if (!pending)
        pending.emplace();
    auto& change = pending->carry[currency];
    if (amount == 0)
        change.reset();
    else
        change = amount;
}

void RewardsDB::set_pending_credited(currency_index currency, const oxen::uint128& amount) {
    if (!pending)
        pending.emplace();
    pending->credited[currency] = amount;
}

void RewardsDB::update_pending_rows(const std::function<bool(lifetime_row&)>& f) {
    if (!pending)
        pending.emplace();
    lifetime.for_each(height, [this](const auto& key, const auto& row) {
        pending->lifetime.try_emplace(key, row);
    });
    for (auto& [key, row] : pending->lifetime)
        if (row && !f(*row))
            row.reset();
}

void RewardsDB::update_pending_rows(const std::function<bool(oxen_row&)>& f) {
    if (!pending)
        pending.emplace();
    oxen.for_each(height, [this](const auto& addr, const auto& row) {
        pending->oxen.try_emplace(addr, row);
    });
    for (auto& [addr, row] : pending->oxen)
        if (row && !f(*row))
            row.reset();
}

// The caller holds (at least) a shared lock on the in-memory state, or is the block thread.
//
// A wallet_info is of SESH alone (its rows are SESH's, and it counts SESH's delayed payments):
// reward_money can't hold other currencies' amounts, which (as FOLD stakes do) can exceed 2^63.
RewardsDB::wallet_info RewardsDB::make_wallet_info(
        uint64_t at_height,
        const rewards_address& addr,
        const address_rows& rows,
        std::optional<hf> hf_version) const {
    wallet_info info{at_height, rows.lifetime || rows.oxen};
    if (!info.found)
        return info;

    if (!hf_version)
        hf_version = get_network_version(nettype, at_height);
    if (rows.lifetime) {
        const auto& row = *rows.lifetime;
        info.lifetime_locked_stakes =
                reward_money::from_db_atomic(as_db_int(row.lifetime_locked_stakes));
        info.lifetime_unlocked_stakes =
                reward_money::from_db_atomic(as_db_int(row.lifetime_unlocked_stakes));
        info.lifetime_liquidated_stakes =
                reward_money::from_db_atomic(as_db_int(row.lifetime_liquidated_stakes));
        info.lifetime_rewards =
                reward_money::from_db_amount(as_db_int(row.lifetime_rewards), *hf_version);
        // Whatever stakes came back via unlocking, plus every reward ever earned; liquidated
        // amounts don't come back, and so aren't in `lifetime_unlocked_stakes`.
        info.amount = info.lifetime_unlocked_stakes + info.lifetime_rewards;
    } else {
        assert(rows.oxen->amount >= 0);
        info.amount = reward_money::from_db_amount(rows.oxen->amount, *hf_version);
    }
    // LOCKED = STAKES_IN - STAKES_OUT, where STAKES_IN are contributions made, and STAKES_OUT
    // consists of both the amount that got released back to you (lifetime_unlocked_stakes)
    // *and* any liquidation amounts that got subtracted from your balance in case of a
    // liquidation (to match the liquidation amount that got transferred into the pool and
    // liquidator via the SNRewards contract liquidation call).
    info.locked_stakes = info.lifetime_locked_stakes - info.lifetime_unlocked_stakes -
                         info.lifetime_liquidated_stakes;

    // NOTE: Delayed payments is only supported on ETH addresses
    if (const auto* eth_addr = std::get_if<eth::address>(&addr)) {
        for (const auto& d : delayed) {
            if (d.addr != *eth_addr || d.currency != SESH_CURRENCY || d.height > at_height ||
                d.payout_height <= at_height)
                continue;
            if (d.amount >= d.liquidation)
                info.timelocked_stakes +=
                        reward_money::from_db_atomic(as_db_int(d.amount - d.liquidation));
            else {
                log::error(
                        logcat,
                        "Internal error: delayed payment liquidation value ({}) is higher than "
                        "the amount ({})",
                        d.liquidation,
                        d.amount);
                assert(d.amount >= d.liquidation);
            }
        }
    }
    return info;
}

oxen::uint128 RewardsDB::add_sn_rewards(hf hf_version, const block_payments& payments) {
    ZoneScoped;
    log::trace(logcat, "RewardsDB::{}", __func__);

    const auto& netconf = get_config(nettype);
    oxen::uint128 credited;
    for (const auto& [vaddr, payment] : payments) {
        auto amount = payment.amount - payment.liquidation;

        log::trace(
                logcat,
                "Adding record for SN reward contributor {} with amount {}",
                log_addr{vaddr, nettype},
                amount);

        if (hf_version >= hf::hf21_eth) {
            const lifetime_key key{vaddr, SESH_CURRENCY};
            const auto reward = nonnegative_amount(
                    amount.to_db_amount(hf_version), "reward", vaddr, key.currency, nettype);
            pending_row(key).lifetime_rewards += reward;
            credited += reward;
        } else {
            auto offset = static_cast<int32_t>(
                    std::get<account_public_address>(vaddr).modulus(netconf.BATCHING_INTERVAL));
            pending_row(vaddr, offset).amount += amount.to_db_amount(hf_version);
        }
    }
    if (hf_version < hf::hf22_eth_fixup)
        credited = credited / BATCH_REWARD_FACTOR;
    return credited;
}

void RewardsDB::add_stake_returns(const stake_returns& returns) {
    ZoneScoped;
    for (const auto& [key, ret] : returns) {
        log::trace(
                logcat,
                "Returning stakes of {} (liquidated {}) to {} in currency {}",
                ret.amount,
                ret.liquidation,
                log_addr{key.address, nettype},
                key.currency);
        auto unlocked = ret.amount - ret.liquidation;
        auto liquidated = ret.liquidation;
        // The SN list never liquidates more than the stake; if it did, the whole stake counts as
        // liquidated, as nothing of it came back.
        if (ret.liquidation > ret.amount) {
            log::error(
                    logcat,
                    "Internal error: stake of {} returned to {} in currency {} has a larger "
                    "liquidation ({}); liquidating all of it",
                    ret.amount,
                    log_addr{key.address, nettype},
                    key.currency,
                    ret.liquidation);
            unlocked = 0;
            liquidated = ret.amount;
        }
        auto& row = pending_row(key);
        row.lifetime_unlocked_stakes += unlocked;
        row.lifetime_liquidated_stakes += liquidated;
    }
}

std::vector<batch_sn_payment> RewardsDB::get_sn_payments(uint64_t block_height) const {
    ZoneScoped;
    log::trace(logcat, "RewardsDB::{}", __func__);

    // <= here because we might have crap in the db that we don't clear until we actually add
    // the HF block later on.  (This is a pretty slim edge case that happened on devnet and is
    // probably virtually impossible on mainnet).
    if (nettype != network_type::FAKECHAIN &&
        block_height <= hard_fork_begins(nettype, hf::hf19_reward_batching).value_or(0))
        return {};

    const auto& conf = get_config(nettype);
    auto hf_version = get_network_version(nettype, block_height);
    assert(hf_version < hf::hf21_eth);  // HF21+ has no auto-payments and shouldn't call this

    // The block before HF21, addresses which have not registered an ETH address for the
    // SESH transition will have their balances paid out, regardless of balance.
    bool pre_hf21_final_payout = false;
    auto hf21_begins = hard_fork_begins(nettype, hf::hf21_eth);
    if (hf21_begins && block_height == *hf21_begins - 1) {
        pre_hf21_final_payout = true;

        if (nettype == network_type::TESTNET) {
            // Testnet forked before this final block payout code was added (and just dropped
            // pending rewards), so skip the handling.
            using namespace oxenc::literals;
            constexpr auto id = "223a7865e16fcab802a1dc17616415bf"_hex_u;
            static_assert(
                    std::equal(
                            id.begin(),
                            id.end(),
                            get_config(network_type::TESTNET).NETWORK_ID.begin()),
                    "If rebooting testnet, remove this workaround code!");

            // TODO: When removing this also remove the workaround in src/oxen_economy.h's
            // burn_needed() function!

            pre_hf21_final_payout = false;
        }
    }

    const auto offset = static_cast<int32_t>(block_height % conf.BATCHING_INTERVAL);
    const auto min_amount =
            static_cast<int64_t>(conf.MIN_BATCH_PAYMENT_AMOUNT * BATCH_REWARD_FACTOR);
    oxen_rows due;
    {
        std::shared_lock lock{mutex};
        oxen.for_each(oxen.newest(), [&](const auto& addr, const auto& row) {
            if (pre_hf21_final_payout || (row.payout_offset == offset && row.amount >= min_amount))
                due.emplace_back(addr, row);
        });
    }
    std::sort(due.begin(), due.end(), [](const auto& a, const auto& b) {
        return rewards_address_less{}(a.first, b.first);
    });

    std::vector<std::pair<account_public_address, reward_money>> accrued_pairs;
    for (const auto& [addr, row] : due)
        accrued_pairs.emplace_back(
                std::get<account_public_address>(addr),
                reward_money::from_db_amount(row.amount, hf_version));

    if (pre_hf21_final_payout)
        log::debug(
                logcat,
                "block before hf21, doing final payout to addresses not registered for "
                "conversion");

    std::vector<batch_sn_payment> payments;

    const auto& sesh_addr_map =
            *oxen::sesh::get_transition_context(nettype, block_height).addresses;
    for (const auto& [address, amount] : accrued_pairs) {
        if (pre_hf21_final_payout) {
            auto addr_str = get_account_address_as_str(nettype, 0, address);

            log::debug(logcat, "address {} has amount {}", addr_str, amount);
            if (sesh_addr_map.contains(addr_str))  // Registered for transition
                continue;

            if (amount.to_coin() > 0) {
                log::debug(logcat, "pre_hf21_final_payout, paying out {}", addr_str);
            } else {
                log::debug(logcat, "pre_hf21_final_payout, skipping {} (truncated to 0)", addr_str);
                continue;  // Insufficient OXEN to payout
            }
        }

        payments.emplace_back(address, amount.truncate());
    }

    return payments;
}

std::optional<RewardsDB::address_rows> RewardsDB::rows_at(
        const rewards_address& addr, uint64_t at_height) const {
    auto l = lifetime.lookup(lifetime_key{addr, SESH_CURRENCY}, at_height);
    auto o = oxen.lookup(addr, at_height);
    if (!l.known || !o.known)
        return std::nullopt;
    return address_rows{std::move(l.row), std::move(o.row)};
}

RewardsDB::wallet_info RewardsDB::current_wallet_info(const rewards_address& address) const {
    std::shared_lock lock{mutex};
    auto h = lifetime.newest();
    auto rows = rows_at(address, h);
    if (!rows)
        return {};
    return make_wallet_info(h, address, *rows);
}

std::optional<RewardsDB::wallet_info> RewardsDB::wallet_info_at(
        const rewards_address& address, uint64_t at_height) const {
    std::shared_lock lock{mutex};
    auto rows = rows_at(address, at_height);
    if (!rows)
        return std::nullopt;
    return make_wallet_info(at_height, address, *rows);
}

RewardsDB::wallet_info RewardsDB::get_accrued_rewards(const eth::address& address) const {
    return current_wallet_info(address);
}

RewardsDB::wallet_info RewardsDB::get_accrued_rewards(const account_public_address& address) const {
    return current_wallet_info(address);
}

std::optional<RewardsDB::wallet_info> RewardsDB::get_accrued_rewards(
        const eth::address& address, uint64_t at_height) const {
    return wallet_info_at(address, at_height);
}

std::optional<RewardsDB::wallet_info> RewardsDB::get_accrued_rewards(
        const account_public_address& address, uint64_t at_height) const {
    return wallet_info_at(address, at_height);
}

RewardsDB::wallet_info RewardsDB::pending_accrued_rewards(
        const eth::address& address, hf hf_version) const {
    return make_wallet_info(height, address, pending_rows(address), hf_version);
}

std::vector<std::pair<rewards_address, RewardsDB::wallet_info>> RewardsDB::get_all_accrued_rewards()
        const {
    ZoneScoped;
    log::trace(logcat, "RewardsDB::{}", __func__);

    std::shared_lock lock{mutex};
    auto h = lifetime.newest();
    std::map<rewards_address, address_rows, rewards_address_less> rows;
    lifetime.for_each(h, [&rows](const lifetime_key& key, const lifetime_row& row) {
        if (key.currency == SESH_CURRENCY)
            rows[key.address].lifetime = row;
    });
    oxen.for_each(h, [&rows](const rewards_address& addr, const oxen_row& row) {
        rows[addr].oxen = row;
    });

    std::vector<std::pair<rewards_address, wallet_info>> result;
    result.reserve(rows.size());
    for (const auto& [addr, r] : rows)
        result.emplace_back(addr, make_wallet_info(h, addr, r));
    return result;
}

// A row's stakes still locked: staked and neither returned nor liquidated (this includes those
// waiting in delayed payments); 0 if more came back than was staked, which only a bug elsewhere
// makes.
static oxen::uint128 locked_stakes(const lifetime_row& row) {
    const auto out = row.lifetime_unlocked_stakes + row.lifetime_liquidated_stakes;
    return out > row.lifetime_locked_stakes ? oxen::uint128{} : row.lifetime_locked_stakes - out;
}

std::vector<RewardsDB::currency_wallet_info> RewardsDB::make_currency_wallet_infos(
        const eth::address& address,
        uint64_t at_height,
        const std::vector<std::optional<lifetime_row>>& rows) const {
    const bool milli_rewards = get_network_version(nettype, at_height) < hf::hf22_eth_fixup;
    std::vector<currency_wallet_info> result(currencies.size());
    for (currency_index c = 0; c < currencies.size(); c++) {
        auto& info = result[c];
        info.currency = c;
        info.token = currencies[c].token;
        if (const auto& row = rows[c]) {
            info.found = true;
            info.lifetime_locked_stakes = row->lifetime_locked_stakes;
            info.lifetime_unlocked_stakes = row->lifetime_unlocked_stakes;
            info.lifetime_liquidated_stakes = row->lifetime_liquidated_stakes;
            // Rewards are milli-atomic before HF22 (as wallet_info's amounts take them, the
            // subatomic part dropped)
            info.lifetime_rewards = milli_rewards
                                          ? row->lifetime_rewards / uint64_t{BATCH_REWARD_FACTOR}
                                          : row->lifetime_rewards;
            info.claimable = info.lifetime_unlocked_stakes + info.lifetime_rewards;
            info.locked_stakes = locked_stakes(*row);
        }
    }
    for (const auto& d : delayed) {
        if (d.addr != address || d.height > at_height || d.payout_height <= at_height ||
            d.currency >= result.size())
            continue;
        if (d.amount >= d.liquidation)
            result[d.currency].timelocked_stakes += d.amount - d.liquidation;
        else
            log::error(
                    logcat,
                    "Internal error: delayed payment liquidation value ({}) is higher than the "
                    "amount ({})",
                    d.liquidation,
                    d.amount);
    }
    return result;
}

std::optional<std::vector<RewardsDB::currency_wallet_info>> RewardsDB::currency_wallet_infos(
        const eth::address& address, uint64_t at_height) const {
    std::shared_lock lock{mutex};
    std::vector<std::optional<lifetime_row>> rows(currencies.size());
    for (currency_index c = 0; c < currencies.size(); c++) {
        auto l = lifetime.lookup(lifetime_key{address, c}, at_height);
        if (!l.known)
            return std::nullopt;
        rows[c] = std::move(l.row);
    }
    return make_currency_wallet_infos(address, at_height, rows);
}

std::pair<uint64_t, std::vector<RewardsDB::currency_wallet_info>> RewardsDB::currency_wallet_infos(
        const eth::address& address) const {
    std::shared_lock lock{mutex};
    const auto h = lifetime.newest();
    std::vector<std::optional<lifetime_row>> rows(currencies.size());
    for (currency_index c = 0; c < currencies.size(); c++)
        rows[c] = current_row(lifetime, lifetime_key{address, c}, h);
    return {h, make_currency_wallet_infos(address, h, rows)};
}

RewardsDB::all_accrued RewardsDB::all_accrued_values() const {
    std::shared_lock lock{mutex};
    all_accrued result;
    result.height = lifetime.newest();
    std::map<eth::address, std::vector<std::optional<lifetime_row>>> eth_rows;
    // An OXEN address's rows: its batch balance, and (on localdev, after HF21) a SESH row
    std::map<rewards_address, address_rows, rewards_address_less> oxen_rows;
    lifetime.for_each(result.height, [&](const lifetime_key& key, const lifetime_row& row) {
        if (const auto* eth = std::get_if<eth::address>(&key.address)) {
            auto& r = eth_rows[*eth];
            r.resize(currencies.size());
            if (key.currency < r.size())
                r[key.currency] = row;
        } else if (key.currency == SESH_CURRENCY)
            oxen_rows[key.address].lifetime = row;
    });
    oxen.for_each(result.height, [&](const rewards_address& addr, const oxen_row& row) {
        oxen_rows[addr].oxen = row;
    });
    result.eth.reserve(eth_rows.size());
    for (const auto& [addr, r] : eth_rows)
        result.eth.emplace_back(addr, make_currency_wallet_infos(addr, result.height, r));
    result.oxen.reserve(oxen_rows.size());
    for (const auto& [addr, r] : oxen_rows)
        result.oxen.emplace_back(
                std::get<account_public_address>(addr), make_wallet_info(result.height, addr, r));
    return result;
}

std::optional<std::vector<claim_balance>> RewardsDB::claim_balances(
        const eth::address& address, uint64_t at_height) const {
    std::shared_lock lock{mutex};
    std::vector<claim_balance> result;
    for (currency_index c = 0; c < currencies.size(); c++) {
        auto l = lifetime.lookup(lifetime_key{address, c}, at_height);
        if (!l.known)
            return std::nullopt;
        if (!l.row)
            continue;
        if (auto amount = l.row->lifetime_unlocked_stakes + l.row->lifetime_rewards; amount > 0)
            result.push_back({currencies[c].token, amount});
    }
    std::ranges::sort(result, [](const claim_balance& a, const claim_balance& b) {
        return std::ranges::lexicographical_compare(a.token.data_, b.token.data_);
    });
    return result;
}

accrued_rows RewardsDB::get_accrued_rows() const {
    std::shared_lock lock{mutex};
    return {lifetime.snapshot_rows(lifetime.newest()), oxen.snapshot_rows(oxen.newest())};
}

void RewardsDB::add_rewards(
        hf hf_version,
        reward_money distribution_amount,
        const service_nodes::service_node_info& sn_info,
        block_payments& payments) const {
    ZoneScoped;

    uint64_t milli_amount;
    if (auto opt_amt = distribution_amount.to_intermediate())
        milli_amount = *opt_amt;
    else {
        // If to_intermediate returns nullopt then the distribution_amount was either negative, or
        // would overflow, but neither of those should be possible here.
        log::critical(
                logcat, "Internal error: invalid SN reward distribution: {}", distribution_amount);
        assert(opt_amt);
        throw std::logic_error{"Invalid SN reward distribution"};
    }

    constexpr reward_money zero{};

    const auto recipients = reward_recipients(hf_version, nettype, sn_info);
    // The calculation below gives a sole recipient exactly `distribution_amount` (the fee, plus a
    // contributor share of req * (amount - fee) / req), so it is credited directly.
    if (recipients.sole) {
        assert(!recipients.eth || sn_info.contributors.size());
        if (distribution_amount > zero)
            payments[*recipients.sole].amount += distribution_amount;
        return;
    }

    // Find out how much is due for the operator: fee_portions/PORTIONS * reward
    static constexpr mul128_div64_by div_staking_portions{old::STAKING_PORTIONS};
    auto operator_fee = reward_money::from_intermediate(div_staking_portions(
            std::get<service_nodes::fee_portions>(sn_info.fee).portions, milli_amount));

    assert(std::get<service_nodes::fee_portions>(sn_info.fee).portions <= old::STAKING_PORTIONS);
    assert(operator_fee <= distribution_amount);

    if (operator_fee > zero) {
        assert(!recipients.eth || sn_info.contributors.size());
        payments[recipients.fee].amount += operator_fee;
    }

    // Pay the balance to all the contributors (including the operator again)
    if (sn_info.contributors.empty())
        return;
    uint64_t milli_post_fee_amt = *(distribution_amount - operator_fee).to_intermediate();
    const uint64_t requirement = sn_info.staking_requirement.to_u64();
    const auto& div_requirement =
            requirement_divisors.try_emplace(requirement, requirement).first->second;

    for (size_t i = 0; i < sn_info.contributors.size(); i++) {
        // (contributor.amount / staking_requirement) * (distribution_amount - operator_fee)
        auto c_reward = reward_money::from_intermediate(
                div_requirement(sn_info.contributors[i].amount.to_u64(), milli_post_fee_amt));
        if (c_reward > zero)
            payments[contributor_recipient(recipients, sn_info, i)].amount += c_reward;
    }
}

void RewardsDB::reward_handler(
        const block& block,
        const service_nodes::service_node_list::state_t& sn_state,
        const service_nodes::block_add_result& block_add) {
    ZoneScoped;
    assert(block.major_version >= hf::hf19_reward_batching);

    if (block.major_version >= feature::WEIGHTED_REWARD_SPLIT) {
        if (!block_add.reward_weights)
            throw std::logic_error{"Internal error: no reward weights for an HF23 block"};
        split_rewards(block.get_height(), block_add.payouts, *block_add.reward_weights);
        add_stake_returns(delayed_payments_due(block.get_height()));
        return;
    }

    // From here on we calculate everything in milli-atomic OXEN/SESH (i.e. thousanths of an atomic
    // unit) so that our integer math has reduced loss from integer division.  Before HF22 that
    // amount goes directly into the database; as of HF22 the final reward for each recipient gets
    // rounded to the nearest atomic unit (so the block's credits can total slightly more than its
    // reward).
    if (block.reward > std::numeric_limits<uint64_t>::max() / BATCH_REWARD_FACTOR)
        throw std::logic_error{"Reward distribution amount is too large"};

    auto block_reward = reward_money::from_coin(block.reward);

    block_payments payments;
    if (block.major_version < feature::ETH_BLS) {
        // Step 1: Pay out the block producer their tx fees (note that, unlike the
        // below, this applies even if the SN isn't currently payable).
        auto base_sn_reward = reward_money::from_coin(oxen::SN_REWARD_HF15);
        if (block_reward < base_sn_reward)
            throw std::logic_error{"Invalid payment: block reward is too small"};
        if (auto tx_fees = block_reward - base_sn_reward;
            tx_fees.to_intermediate() > 0 && block.has_pulse()) {
            auto pulse_leader = sn_state.get_block_producer();
            if (!pulse_leader && !sn_state.sn_list)
                // No sn_list means we're in the test suite, so to make this work, we'll use the
                // block_leader.  (NOTE: this will break if some new core_tests tries expects to
                // award batched backup pulse quorum tx fees as they'll go to the first round
                // leader, rather than the actual producer, but it isn't worth adding to every
                // single state_t to avoid that).
                pulse_leader = sn_state.block_leader;

            if (pulse_leader)
                add_rewards(
                        block.major_version,
                        tx_fees,
                        *sn_state.service_nodes_infos.at(pulse_leader),
                        payments);
        }
        block_reward = base_sn_reward;

        // Step 2: Add Governance reward to the list
        if (nettype != network_type::FAKECHAIN) {
            if (parsed_governance_addr.first != block.major_version) {
                get_account_address_from_str(
                        parsed_governance_addr.second,
                        nettype,
                        get_config(nettype).governance_wallet_address(block.major_version));
                parsed_governance_addr.first = block.major_version;
            }

            auto foundation_reward =
                    reward_money::from_coin(governance_reward_formula(block.major_version));
            payments[parsed_governance_addr.second.address].amount += foundation_reward;
        }
    }

    // Step 3: Iterate over the payable (active for >=24h) N service nodes and pay each node 1/N
    // fraction of the total block reward.
    reward_money per_sn_reward;
    if (const auto N = block_add.payable_nodes.size())
        per_sn_reward = block_reward / N;

    for (const auto& [pubkey, info] : block_add.payable_nodes)
        add_rewards(block.major_version, per_sn_reward, *info, payments);

    auto delayed = delayed_payments_due(block.get_height());
    if (block.major_version >= hf::hf21_eth)
        add_stake_returns(delayed);
    else
        assert(delayed.empty());  // There should be no delayed payments before HF21!

    // (The HF21 transition's credits, made through add_sn_rewards too, aren't the block's reward,
    // and so aren't in its record.)
    const auto credited = add_sn_rewards(block.major_version, payments);
    if (block.major_version >= hf::hf21_eth)
        set_pending_credited(SESH_CURRENCY, credited);
}

void RewardsDB::split_rewards(
        uint64_t block_height,
        std::span<const oxen::uint128> payouts,
        const reward_weights& weights) {
    ZoneScoped;
    std::map<currency_index, oxen::uint128> amounts;
    for (currency_index c = 0; c < payouts.size(); c++)
        amounts[c] = payouts[c];
    const auto hf23 = hard_fork_begins(nettype, feature::WEIGHTED_REWARD_SPLIT);
    if (!hf23 || block_height < *hf23)
        throw std::logic_error{"Internal error: HF23 reward split before HF23"};
    amounts[FOLD_CURRENCY] += oxen::fold_base_emission(block_height - *hf23);
    carry.for_each(
            height, [&amounts](const currency_index& c, const oxen::uint128&) { amounts[c]; });

    for (auto& [currency, amount] : amounts) {
        amount += pending_carry(currency);
        if (amount == 0)
            continue;
        if (amount < oxen::REWARD_SPLIT_MINIMUM) {
            set_pending_carry(currency, amount);
            continue;
        }
        oxen::uint128 credited;
        for (const auto& [addr, weight] : weights) {
            if (weight > REWARD_WEIGHT_WHOLE)
                throw std::logic_error{"Internal error: a reward weight above the whole"};
            const auto credit =
                    weight == REWARD_WEIGHT_WHOLE ? amount : amount.mul_frac(weight.lo());
            if (credit == 0)
                continue;
            pending_row(lifetime_key{addr, currency}).lifetime_rewards += credit;
            credited += credit;
        }
        // The weights sum to at most the whole, so this can't happen; if it somehow did, the carry
        // would wrap around.
        assert(credited <= amount);
        if (credited > amount)
            throw std::logic_error{
                    "Internal error: the reward split credited {} of {} in currency {}"_format(
                            credited, amount, currency)};
        set_pending_carry(currency, amount - credited);
        set_pending_credited(currency, credited);
    }
}

std::vector<delayed_payment> RewardsDB::get_delayed_payments() const {
    ZoneScoped;
    std::vector<delayed_payment> result;
    std::shared_lock lock{mutex};
    for (const auto& d : delayed)
        if (d.payout_height > lifetime.newest())
            result.push_back(d);
    return result;
}

std::vector<delayed_payment> RewardsDB::get_delayed_payments(const eth::address& addr) const {
    ZoneScoped;
    std::vector<delayed_payment> result;
    std::shared_lock lock{mutex};
    for (const auto& d : delayed)
        if (d.addr == addr && d.payout_height > lifetime.newest())
            result.push_back(d);
    return result;
}

stake_returns RewardsDB::delayed_payments_due(uint64_t payout_height) const {
    stake_returns result;
    for (const auto& d : delayed)
        if (d.payout_height == payout_height) {
            auto& r = result[lifetime_key{d.addr, d.currency}];
            r.amount += d.amount;
            r.liquidation += d.liquidation;
        }
    return result;
}

currency_index RewardsDB::stake_currency(const eth::address& staking_token) const {
    if (!staking_token)
        return SESH_CURRENCY;
    for (currency_index c = 0; c < currencies.size(); c++)
        if (currencies[c].token == staking_token)
            return c;
    throw std::logic_error{
            "Internal error: staking token {} isn't a reward currency"_format(staking_token)};
}

void RewardsDB::submit_stakes_metadata(const service_nodes::block_add_result& block_add) {
    // NOTE: Submit locked stakes.  New ETH addresses that are staking may not have a row yet if
    // it's their first time, because they haven't received rewards yet.
    for (const auto& stake : block_add.locked_stakes) {
        assert(stake.amount > 0);
        const lifetime_key key{stake.addr, stake_currency(stake.staking_token)};
        auto& locked = pending_row(key).lifetime_locked_stakes;
        [[maybe_unused]] const auto before = locked;
        locked += stake.amount;
        log::trace(
                logcat,
                "SN contributor {} at height {} locked {} in currency {} ({} => {} total) into SN "
                "{}",
                log_addr{stake.addr},
                height + 1,
                stake.amount,
                key.currency,
                before,
                locked,
                stake.sn);
    }

    // NOTE: Submit purge stakes
    // For purged stakes, these funds have "disappeared" from the contract (node is in the SNL
    // but _not_ in the contract). To account for this we need to undo the stakes we counted as
    // being locked up.
    for (const auto& purge : block_add.purged_stakes) {
        assert(purge.amount > 0);
        const lifetime_key key{purge.addr, stake_currency(purge.staking_token)};

        // A purge of an address without a row has nothing to undo
        const auto before = pending_lookup(key);
        if (!before) {
            log::error(
                    logcat,
                    "Internal error: SN contributor ({}) purged a stake ({} in currency {}) "
                    "but has nothing locked",
                    log_addr{purge.addr},
                    purge.amount,
                    key.currency);
            continue;
        }
        if (locked_stakes(*before) < purge.amount)
            log::error(
                    logcat,
                    "Internal error: SN contributor ({}) purged more stake ({} in currency {}) "
                    "than is available in their locked balance ({})",
                    log_addr{purge.addr},
                    purge.amount,
                    key.currency,
                    locked_stakes(*before));

        // Can't go below zero: a purge of more than was ever locked (only possible through a bug)
        // leaves nothing locked, and the block is still accepted.
        auto& locked = pending_row(key).lifetime_locked_stakes;
        if (purge.amount > locked) {
            log::error(
                    logcat,
                    "Internal error: purging {} from the lifetime_locked_stakes of {} in currency "
                    "{}, which is only {}; leaving it at 0",
                    purge.amount,
                    log_addr{purge.addr},
                    key.currency,
                    locked);
            locked = 0;
        } else
            locked -= purge.amount;
        log::trace(
                logcat,
                "SN contributor {} at height {} purged {} in currency {} ({} => {} total) from SN "
                "{}",
                log_addr{purge.addr},
                height + 1,
                purge.amount,
                key.currency,
                before->lifetime_locked_stakes,
                locked,
                purge.sn);
    }
}

void RewardsDB::clear_accrued_rewards() {
    update_pending_rows([](lifetime_row&) { return false; });
    update_pending_rows([](oxen_row&) { return false; });
}

void RewardsDB::convert_hf22() {
    log::debug(logcat, "Converting accrued values to atomic SESH");
    update_pending_rows([](lifetime_row& row) {
        row.lifetime_rewards = row.lifetime_rewards / BATCH_REWARD_FACTOR;
        return true;
    });
    update_pending_rows([](oxen_row& row) {
        row.amount /= BATCH_REWARD_FACTOR;
        return true;
    });
}

bool RewardsDB::add_block(
        const block& block,
        const service_nodes::service_node_list::state_t& service_nodes_state,
        const service_nodes::block_add_result& block_add,
        const std::optional<service_nodes::rescan_context>& rescan,
        SQLite::Transaction* active_tx) {
    ZoneScoped;
    auto block_height = block.get_height();
    log::trace(logcat, "RewardsDB::{} called on height: {}", __func__, block_height);

    auto hf_version = block.major_version;
    if (hf_version < hf::hf9_service_nodes) {
        // Before HF9 the service node list is empty and just follows the chain (whatever height it
        // was reset or detached to), and so do the rewards, which move in lock-step with it.
        pending.reset();
        std::unique_lock lock{mutex};
        lifetime.reset(block_height, {});
        oxen.reset(block_height, {});
        carry.reset(block_height, {});
        credits.reset(block_height, {});
        credited_from = block_height + 1;
        delayed.clear();
        height = block_height;
        return true;
    }

    if (hf_version >= hf::hf19_reward_batching && block_height == hf19_height()) {
        log::debug(logcat, "Batching of Service Node Rewards Begins");
        auto conn = db.conn();
        auto transaction = own_tx(conn, active_tx);
        reset_to(conn, block_height - 1);
        if (transaction)
            transaction->commit();
    }

    if (block_height != height + 1) {
        log::error(
                logcat,
                "Block height ({}) out of sync with batching database ({})",
                block_height,
                (height + 1));
        pending.reset();
        return false;
    }

    try {
        if (hf_version >= hf::hf19_reward_batching) {
            // We query our own values as a source of truth to verify the blocks payments against.
            // The calculated_rewards variable contains a known good list of who should have been
            // paid in this block this only applies before the ETH BLS hard fork. After that the
            // rewards are claimed by the users when they wish
            std::vector<batch_sn_payment> calculated_rewards;
            if (hf_version < feature::ETH_BLS)
                calculated_rewards = get_sn_payments(block_height);

            // We iterate through the block's coinbase payments and build a copy of our own list of
            // the payments miner_tx_vouts this will be compared against calculated_rewards and if
            // they match we know the block is paying the correct people only.
            std::vector<std::pair<crypto::public_key, uint64_t>> miner_tx_vouts;
            if (block.miner_tx)
                for (auto& vout : block.miner_tx->vout)
                    miner_tx_vouts.emplace_back(
                            std::get<txout_to_key>(vout.target).key, vout.amount);

            // Checks the miner transaction's vouts are right, and subtracts them as paid
            if (!validate_batch_payment(miner_tx_vouts, calculated_rewards, block_height, rescan)) {
                pending.reset();
                return false;
            }

            reward_handler(block, service_nodes_state, block_add);
            if (hf_version >= hf::hf21_eth)
                submit_stakes_metadata(block_add);
        }

        add_delayed_payments(block_add.exited_stakes, block_height);
        // A passing vote for a token that isn't a currency creates it, at the next index; of
        // several for one token passing together, the first does.
        for (const auto& vote : block_add.passed_votes) {
            auto is_vote_token = [&](const auto& c) { return c.token == vote.token; };
            if (std::ranges::any_of(currencies, is_vote_token) ||
                (pending && std::ranges::any_of(pending->currencies, is_vote_token)))
                continue;
            if (!pending)
                pending.emplace();
            pending->currencies.push_back({vote.token, block_height});
        }
        publish_block(rescan, active_tx);
    } catch (std::exception& e) {
        pending.reset();
        log::error(
                logcat,
                "Error adding reward payments at block {}: {}",
                block.get_height(),
                e.what());
        return false;
    }
    return true;
}

void RewardsDB::publish_block(
        const std::optional<service_nodes::rescan_context>& rescan,
        SQLite::Transaction* active_tx) {
    const uint64_t block_height = height + 1;
    pending_block changes = pending ? std::move(*pending) : pending_block{};
    pending.reset();
    for (const auto& [addr, row] : changes.oxen)
        if (row && row->amount < 0)
            throw std::runtime_error{
                    "Accrued amount of {} would become negative"_format(log_addr{addr, nettype})};

    // Every block's credits replace the previous block's, rather than carrying forward from it.
    carry_changes credited_changes;
    credits.for_each(height, [&](const currency_index& c, const oxen::uint128&) {
        credited_changes[c] = std::nullopt;
    });
    for (const auto& [c, amount] : changes.credited)
        credited_changes[c] = amount == 0 ? std::nullopt : std::optional{amount};

    {
        std::unique_lock lock{mutex};
        lifetime.advance(block_height, changes.lifetime);
        oxen.advance(block_height, changes.oxen);
        carry.advance(block_height, changes.carry);
        credits.advance(block_height, credited_changes);
        delayed.insert(delayed.end(), changes.delayed.begin(), changes.delayed.end());
        std::erase_if(delayed, [oldest = lifetime.oldest()](const auto& d) {
            return d.payout_height <= oldest;
        });
        currencies.insert(currencies.end(), changes.currencies.begin(), changes.currencies.end());
        height = block_height;
    }

    bool snapshot = wants_snapshot(block_height, rescan);
    std::vector<block_reward_record> record;
    if (full_history && is_hard_fork_at_least(nettype, hf::hf21_eth, block_height))
        record = record_in_memory(block_height);
    if (!snapshot && changes.delayed.empty() && changes.currencies.empty() && record.empty())
        return;
    try {
        auto conn = db.conn();
        atomic_write write{conn, active_tx, "rewards_add_block"};
        for (size_t i = 0, first = currencies.size() - changes.currencies.size();
             i < changes.currencies.size();
             i++)
            conn.prepared_exec(
                    "INSERT INTO currencies (id, address, height) VALUES (?, ?, ?)",
                    as_i64(first + i),
                    span_guts(changes.currencies[i].token),
                    as_i64(changes.currencies[i].height));
        for (const auto& d : changes.delayed)
            conn.prepared_exec(
                    "INSERT INTO delayed_payments (address, currency, amount, liquidation_amount,"
                    " payout_height, height, block_height, block_tx_index, contributor_index)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    address_id(conn, span_guts(d.addr)),
                    d.currency,
                    oxen::to_be_minimal(d.amount).span(),
                    oxen::to_be_minimal(d.liquidation).span(),
                    as_i64(d.payout_height),
                    as_i64(d.height),
                    d.block_height,
                    d.block_tx_index,
                    d.contributor_index);
        for (const auto& r : record)
            conn.prepared_exec(
                    "INSERT INTO rewards_block (height, currency, credited, carried)"
                    " VALUES (?, ?, ?, ?)",
                    as_i64(block_height),
                    r.currency,
                    oxen::to_be_minimal(r.credited).span(),
                    oxen::to_be_minimal(r.carried).span());
        if (snapshot)
            write_snapshot(conn, block_height);
        write.commit();
    } catch (...) {
        std::unique_lock lock{mutex};
        lifetime.rewind(block_height - 1);
        oxen.rewind(block_height - 1);
        carry.rewind(block_height - 1);
        credits.rewind(block_height - 1);
        std::erase_if(delayed, [block_height](const auto& d) { return d.height == block_height; });
        std::erase_if(
                currencies, [block_height](const auto& c) { return c.height == block_height; });
        height = block_height - 1;
        throw;
    }
}

void RewardsDB::add_delayed_payments(
        std::span<const service_nodes::delayed_stake> stakes, uint64_t at_height) {
    ZoneScoped;
    if (stakes.empty())
        return;
    if (!pending)
        pending.emplace();

    for (const auto& [payment, payout_height] : stakes) {
        // Each exit stake is identified by where its event is in the chain, which (as the stored
        // delayed payments' UNIQUE constraint requires) only one payment may come from.
        auto same = [&p = payment](const delayed_payment& d) {
            return d.block_height == p.block_height && d.block_tx_index == p.tx_index &&
                   d.contributor_index == p.contributor_index;
        };
        if (std::ranges::any_of(delayed, same) || std::ranges::any_of(pending->delayed, same)) {
            log::error(
                    logcat,
                    "Error returning stakes: a delayed payment already exists for contributor {} "
                    "of "
                    "the exit at block {}",
                    payment.contributor_index,
                    payment.block_height);
            continue;
        }

        log::trace(
                logcat,
                "Adding delayed payment for SN reward contributor {} with amount {}; height {};"
                " payout height {}",
                log_addr{payment.addr},
                payment.amount,
                at_height,
                payout_height);
        assert(payout_height > at_height);
        pending->delayed.push_back(
                {.addr = payment.addr,
                 .currency = stake_currency(payment.staking_token),
                 .amount = payment.amount,
                 .liquidation = payment.liquidation,
                 .payout_height = payout_height,
                 .height = at_height,
                 .block_height = payment.block_height,
                 .block_tx_index = payment.tx_index,
                 .contributor_index = payment.contributor_index});
    }
}

bool RewardsDB::wants_snapshot(
        uint64_t h, const std::optional<service_nodes::rescan_context>& rescan) const {
    const auto& netconf = get_config(nettype);
    const bool grid = h % service_nodes::STATE_SNAPSHOT_INTERVAL == 0;
    const bool archive = !kept_history && h % netconf.HISTORY_ARCHIVE_INTERVAL == 0;
    if (!rescan || full_history)
        return grid || archive;

    // A rescan doesn't write the snapshots that the retention rules would delete again before it
    // reaches the top of the chain (as the SN list doesn't write the states it would delete).
    const uint64_t top = rescan->top_block_height > 0 ? rescan->top_block_height - 1 : 0;
    const uint64_t below_top = top > h ? top - h : 0;
    const uint64_t keep_grid = kept_history ? history_window(nettype, kept_history, top + 1)
                                            : 3 * service_nodes::STATE_SNAPSHOT_INTERVAL;
    return (grid && below_top < keep_grid) ||
           (archive && h >= service_nodes::oldest_retained_archive(netconf, top));
}

void RewardsDB::write_snapshot(Connection& conn, uint64_t h) {
    ZoneScoped;
    conn.prepared_exec("DELETE FROM rewards_snapshot_heights WHERE height = ?", as_i64(h));
    conn.prepared_exec("INSERT INTO rewards_snapshot_heights (height) VALUES (?)", as_i64(h));
    for (const auto& [addr, row] : oxen.snapshot_rows(h))
        conn.prepared_exec(
                "INSERT INTO rewards_snapshots_oxen (height, address, amount, payout_offset)"
                " VALUES (?, ?, ?, ?)",
                as_i64(h),
                address_bytes(addr),
                row.amount,
                row.payout_offset);
    for (const auto& [key, row] : lifetime.snapshot_rows(h))
        conn.prepared_exec(
                "INSERT INTO rewards_snapshots (height, address, currency, lifetime_locked_stakes,"
                " lifetime_unlocked_stakes, lifetime_liquidated_stakes, lifetime_rewards)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                as_i64(h),
                address_id(conn, address_bytes(key.address)),
                key.currency,
                oxen::to_be_minimal(row.lifetime_locked_stakes).span(),
                oxen::to_be_minimal(row.lifetime_unlocked_stakes).span(),
                oxen::to_be_minimal(row.lifetime_liquidated_stakes).span(),
                oxen::to_be_minimal(row.lifetime_rewards).span());
    for (const auto& [currency, amount] : carry.snapshot_rows(h))
        conn.prepared_exec(
                "INSERT INTO rewards_carry (height, currency, amount) VALUES (?, ?, ?)",
                as_i64(h),
                currency,
                oxen::to_be_minimal(amount).span());

    // The retention rules (see RewardsDB, kept_history and full_history)
    if (!full_history) {
        const auto& netconf = get_config(nettype);
        if (kept_history) {
            if (const uint64_t window = history_window(nettype, kept_history, h + 1);
                h + 1 > window)
                conn.prepared_exec(
                        "DELETE FROM rewards_snapshot_heights WHERE height < ?",
                        as_i64(h + 1 - window));
        } else if (
                auto third_newest = conn.prepared_maybe_get<int64_t>(
                        "SELECT height FROM rewards_snapshot_heights"
                        " ORDER BY height DESC LIMIT 1 OFFSET 2"))
            conn.prepared_exec(
                    "DELETE FROM rewards_snapshot_heights WHERE height < ?"
                    " AND NOT (height % ? = 0 AND height >= ?)",
                    *third_newest,
                    as_i64(netconf.HISTORY_ARCHIVE_INTERVAL),
                    as_i64(service_nodes::oldest_retained_archive(netconf, h)));
        // A node that kept the full history before keeps none of it now
        conn.prepared_exec("DELETE FROM rewards_block WHERE height < ?", as_i64(lifetime.oldest()));
    }
    conn.prepared_exec(
            "DELETE FROM delayed_payments"
            " WHERE payout_height <= (SELECT MIN(height) FROM rewards_snapshot_heights)");
}

bool RewardsDB::validate_batch_payment(
        const std::vector<std::pair<crypto::public_key, uint64_t>>& miner_tx_vouts,
        const std::vector<batch_sn_payment>& calculated_payments_from_batching_db,
        uint64_t block_height,
        const std::optional<service_nodes::rescan_context>& rescan) {
    ZoneScoped;
    log::trace(logcat, "RewardsDB::{}", __func__);

    std::span<const batch_sn_payment> payments = calculated_payments_from_batching_db;
    if (!rescan || !rescan->skip_verify) {
        if (miner_tx_vouts.size() != calculated_payments_from_batching_db.size()) {
            log::error(
                    logcat,
                    "Length of batch payments ({}) does not match block vouts ({})",
                    calculated_payments_from_batching_db.size(),
                    miner_tx_vouts.size());
            return false;
        }

        uint64_t total_oxen_payout_in_our_db = 0;
        for (const auto& payment : calculated_payments_from_batching_db)
            total_oxen_payout_in_our_db += payment.amount.to_coin();
        uint64_t total_oxen_payout_in_vouts = 0;
        std::vector<batch_sn_payment> finalised_payments;
        const auto deterministic_keypair = get_deterministic_keypair_from_height(block_height);
        for (size_t vout_index = 0; vout_index < miner_tx_vouts.size(); vout_index++) {
            const auto& [pubkey, amt] = miner_tx_vouts[vout_index];
            auto amount = reward_money::from_coin(amt);
            const auto& from_db = calculated_payments_from_batching_db[vout_index];
            if (amount != from_db.amount) {
                log::error(
                        logcat,
                        "Batched payout amount incorrect. Should be {}, not {}",
                        from_db.amount,
                        amount);
                return false;
            }
            crypto::public_key out_eph_public_key{};
            if (!get_deterministic_output_key(
                        from_db.address, deterministic_keypair, vout_index, out_eph_public_key)) {
                log::error(logcat, "Failed to generate output one-time public key");
                return false;
            }
            if (tools::view_guts(pubkey) != tools::view_guts(out_eph_public_key)) {
                log::error(logcat, "Output ephemeral public key does not match");
                return false;
            }
            total_oxen_payout_in_vouts += amount.to_coin();
            finalised_payments.emplace_back(from_db.address, amount);
        }
        if (total_oxen_payout_in_vouts != total_oxen_payout_in_our_db) {
            log::error(
                    logcat,
                    "Total batched payout amount incorrect. Should be {}, not {}",
                    total_oxen_payout_in_our_db,
                    total_oxen_payout_in_vouts);
            return false;
        }
    }

    return save_payments(block_height, payments);
}

bool RewardsDB::save_payments(
        uint64_t block_height, std::span<const batch_sn_payment> paid_amounts) {
    ZoneScoped;
    log::trace(logcat, "RewardsDB::{}", __func__);

    for (const auto& payment : paid_amounts) {
        const rewards_address addr = payment.address;
        if (auto row = pending_lookup(addr)) {
            // Truncate the thousanths amount to an atomic OXEN:
            // Hard-code hf20 here because this code only runs in HF20 and earlier (and
            // from_db_amount is the same for everything <= 21).
            auto amount = reward_money::from_db_amount(row->amount, hf::hf20_eth_transition);
            if (amount.truncate() != payment.amount) {
                log::error(
                        logcat,
                        "Invalid amounts passed in to save payments for {addr}: received {recv}, "
                        "expected {expected} (truncated from {untrunc})",
                        "addr"_a = log_addr{payment.address, nettype},
                        "recv"_a = payment.amount,
                        "expected"_a = amount.truncate(),
                        "untrunc"_a = amount);
                return false;
            }

            pending_row(addr, row->payout_offset).amount -=
                    payment.amount.to_db_amount(hf::hf20_eth_transition);
        } else {
            // This shouldn't occur: we validate payout addresses much earlier in the block
            // validation.
            log::error(
                    logcat,
                    "Internal error: Invalid amounts passed in to save payments for address {}: "
                    "that address has no accrued rewards",
                    log_addr{payment.address, nettype});
            return false;
        }
    }

    // NOTE: For pre-ETH hardfork. Oxen SN's were paid and the amount paid was subtracted
    // from the accumulated amount in the DB. After the ETH hardfork the DB tracks
    // the lifetime rewards and instead the smart contract tracks how much has been paid
    // out. The delta in how much the DB has allocated and how much the smart contract
    // has paid is the amount owed.
    //
    // In other words after hardforking, rewards amounts are strictly accumulative which
    // means this condition will never trigger.
    //
    // Paid amounts is only populated with miner-tx, OXEN style payments. This array is empty
    // if payouts are being done with SESH rewards.
    if (paid_amounts.size()) {
        std::vector<rewards_address> zeroed;
        oxen.for_each(height, [&](const auto& addr, const auto& row) {
            if (row.amount == 0 && !pending->oxen.count(addr))
                zeroed.push_back(addr);
        });
        for (auto& [addr, row] : pending->oxen)
            if (row && row->amount == 0)
                row.reset();
        for (const auto& addr : zeroed)
            pending->oxen[addr] = std::nullopt;
    }
    return true;
}

std::optional<uint64_t> RewardsDB::fixup(bool recheck, SQLite::Transaction* active_tx) {
    auto conn = db.conn();
    auto tx = own_tx(conn, active_tx);

    auto with_commit = [&tx](std::optional<uint64_t> ret) {
        if (tx)
            tx->commit();
        return ret;
    };

    if (recheck) {
        if (auto failed = first_failed_checksum(conn)) {
            log::critical(
                    logcat,
                    "Database fixup recheck failed: the rewards snapshot at height {} still fails "
                    "its checksum",
                    *failed);
            return with_commit(0);  // any non-nullopt signifies the failure
        }
        return with_commit(std::nullopt);
    }

    const auto prev_db_version = get_fixup_version(conn).value_or(0);
    if (prev_db_version >= FIXUP_MAX)
        return with_commit(std::nullopt);

    // Raised in the same transaction as the deletions below, which leave nothing that would need
    // them again, so that a node stopped during the rescan carries on from what is left.
    set_fixup_version(conn, FIXUP_MAX);

    if (nettype != cryptonote::network_type::MAINNET)
        return with_commit(std::nullopt);

    uint64_t restored;
    if (prev_db_version < FIXUP_DELAYED_PAYMENT_REWARDS) {
        // Older versions could leave rows out of delayed_payments (which go missing from the
        // rewards when they should have paid out), and those errors are in every snapshot after
        // them: rescan everything (unless there is nothing yet from HF21 on to have them).
        if (height < get_hard_fork_heights(nettype, hf::hf21_eth).first.value())
            return with_commit(std::nullopt);
        log::warning(logcat, "Deleting all stored rewards, to be rescanned from the start");
        reset_to(conn, 0);
        restored = hf19_height() - 1;
    } else {
        if (!shares_blockchain_db || kept_history)
            return with_commit(std::nullopt);
        auto failed = first_failed_checksum(conn);
        if (!failed)
            return with_commit(std::nullopt);

        log::warning(logcat, "Deleting the rewards snapshots from height {}", *failed);
        conn.prepared_exec("DELETE FROM rewards_snapshot_heights WHERE height >= ?", *failed);

        if (height >= static_cast<uint64_t>(snapshots::height)) {
            conn.prepared_exec(
                    "INSERT INTO rewards_snapshot_heights (height) VALUES (?)", snapshots::height);
            for (auto& r : snapshots::batched_payments)
                conn.prepared_exec(
                        "INSERT INTO rewards_snapshots (height, address, currency,"
                        " lifetime_locked_stakes, lifetime_unlocked_stakes,"
                        " lifetime_liquidated_stakes, lifetime_rewards)"
                        " VALUES (?, ?, ?, ?, ?, ?, ?)",
                        snapshots::height,
                        address_id(conn, span_guts(r.addr)),
                        SESH_CURRENCY,
                        oxen::to_be_minimal(oxen::uint128{r.lifetime_locked_stakes}).span(),
                        oxen::to_be_minimal(oxen::uint128{r.lifetime_unlocked_stakes}).span(),
                        oxen::to_be_minimal(oxen::uint128{r.lifetime_liquidated_stakes}).span(),
                        oxen::to_be_minimal(oxen::uint128{r.lifetime_rewards}).span());
            log::warning(logcat, "Loaded reward archive snapshot for height {}", snapshots::height);
        }

        // The delayed payments added above the restored height are deleted by load_stored, and
        // added again by the rescan.
        if (auto newest = conn.prepared_get<std::optional<int64_t>>(
                    "SELECT MAX(height) FROM rewards_snapshot_heights")) {
            restored = as_u64(*newest);
            load_stored(conn, restored);
        } else {
            reset_to(conn, 0);
            restored = hf19_height() - 1;
        }
    }

    if (tx)
        tx->commit();

    log::warning(logcat, "Forcing rescan from block {} to ensure correct reward values", restored);
    return restored;
}

}  // namespace cryptonote
