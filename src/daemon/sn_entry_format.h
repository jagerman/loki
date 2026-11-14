#pragma once

#include <nlohmann/json.hpp>
#include <string>
#include <string_view>

#include "common/format.h"

namespace daemonize {

// The IP address and ports of a get_service_nodes entry, as print_sn shows them.  The entry has
// none of them until this oxend has the node's uptime proof (which one that has only just
// registered, for instance, won't have sent yet).
inline std::string format_sn_address_and_ports(
        const nlohmann::json& entry, bool have_storage_server) {
    using namespace std::literals;
    std::string out;
    if (entry.value("public_ip", "0.0.0.0"s) == "0.0.0.0")
        out = "(Awaiting confirmation from network)";
    else
        out = "{} "_format(entry["public_ip"].get<std::string_view>());
    if (have_storage_server) {
        auto https = entry.find("storage_port");
        auto omq = entry.find("storage_lmq_port");
        if (https != entry.end() && omq != entry.end())
            out += ": {} (storage https), :{} (storage omq), "_format(
                    https->get<uint16_t>(), omq->get<uint16_t>());
        else
            out += ": (storage ports not received yet), ";
    }
    if (auto quorumnet_port_it = entry.find("quorumnet_port"); quorumnet_port_it != entry.end())
        out += ":{} (oxen quorums)"_format(quorumnet_port_it->get<uint16_t>());
    else
        out += ": (oxen quorums port not received yet)";
    return out;
}

// The version of an auxiliary service (`prefix` "storage_server", "session_router" or "lokinet")
// in a get_service_nodes entry; 0.0.0 if it has none, as without an uptime proof.
inline std::array<int, 3> sn_service_version(
        const nlohmann::json& entry, const std::string& prefix) {
    std::array<int, 3> ver{};
    if (auto it = entry.find(prefix + "_version"); it != entry.end() && it->is_array())
        ver = it->get<std::array<int, 3>>();
    return ver;
}

}  // namespace daemonize
