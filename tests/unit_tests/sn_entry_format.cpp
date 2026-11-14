#include "daemon/sn_entry_format.h"

#include <gtest/gtest.h>

namespace {

using nlohmann::json;

TEST(sn_entry_format, address_and_ports) {
    const json entry{
            {"public_ip", "1.2.3.4"},
            {"storage_port", 22100},
            {"storage_lmq_port", 22400},
            {"quorumnet_port", 22500}};
    EXPECT_EQ(
            daemonize::format_sn_address_and_ports(entry, true),
            "1.2.3.4 : 22100 (storage https), :22400 (storage omq), :22500 (oxen quorums)");
    EXPECT_EQ(
            daemonize::format_sn_address_and_ports(entry, false), "1.2.3.4 :22500 (oxen quorums)");
}

// A node whose uptime proof this oxend doesn't have (such as one that has just registered) has no
// address or ports in its entry at all
TEST(sn_entry_format, without_an_uptime_proof) {
    const json entry{{"service_node_pubkey", "b23e7726"}, {"active", true}};
    EXPECT_EQ(
            daemonize::format_sn_address_and_ports(entry, true),
            "(Awaiting confirmation from network): (storage ports not received yet), : (oxen "
            "quorums port not received yet)");
    EXPECT_EQ(
            daemonize::format_sn_address_and_ports(entry, false),
            "(Awaiting confirmation from network): (oxen quorums port not received yet)");
}

TEST(sn_entry_format, service_versions) {
    const json entry{{"storage_server_version", {2, 11, 0}}};
    EXPECT_EQ(
            daemonize::sn_service_version(entry, "storage_server"), (std::array<int, 3>{2, 11, 0}));
    // As without an uptime proof
    EXPECT_EQ(daemonize::sn_service_version(entry, "lokinet"), (std::array<int, 3>{0, 0, 0}));
}

}  // namespace
