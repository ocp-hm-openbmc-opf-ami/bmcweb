// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors
#include "registries.hpp"

#include "registries_selector.hpp"
#include "registries/certificate_service_message_registry.hpp"
#include "registries/license_message_registry.hpp"
#include "registries/nm_message_registry.hpp"
#include "registries/telemetry_message_registry.hpp"
#include "registries/update_message_registry.hpp"
#include "str_utility.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <format>
#include <functional>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace redfish::registries
{

std::optional<RegistryEntryRef>
    getRegistryFromPrefix(const std::string& registryName)
{
    static std::array<RegistryEntry, 15> entries = {{
        {amionetree::header, nullptr, amionetree::registry},
        {base::header, base::url, base::registry},
        {certificate::header, nullptr, certificate::registry},
        {eventlog::header, nullptr, eventlog::registry},
        {heartbeat_event::header, heartbeat_event::url,
         heartbeat_event::registry},
        {ipmi::header, nullptr, ipmi::registry},
        {license::header, license::url, license::registry},
        {nm::header, nullptr, nm::registry},
        {openbmc::header, openbmc::url, openbmc::registry},
        {resource_event::header, resource_event::url, resource_event::registry},
        {security::header, nullptr, security::registry},
        {task_event::header, task_event::url, task_event::registry},
        {task::header, nullptr, task::registry},
        {telemetry::header, telemetry::url, telemetry::registry},
        {update::header, update::url, update::registry},
    }};

    std::string_view lookup = registryName;
    if (lookup.ends_with('/'))
    {
        lookup.remove_suffix(1);
    }
    if (lookup.ends_with(".json"))
    {
        lookup.remove_suffix(5);
    }
    for (RegistryEntry& entry : entries)
    {
        const Header& header = entry.header;
        const std::string_view prefix = header.registryPrefix;
        if (lookup == prefix ||
            lookup == std::format("{}.{}.{}.{}", prefix, header.versionMajor,
                                  header.versionMinor, header.versionPatch) ||
            lookup == std::format("{}.{}{}.{}", prefix, header.versionMajor,
                                  header.versionMinor, header.versionPatch) ||
            lookup == std::format("{}{}.{}.{}", prefix, header.versionMajor,
                                  header.versionMinor, header.versionPatch))
        {
            return std::ref(entry);
        }
    }
    return std::nullopt;
}

MessageEntries getRegistryMessagesFromPrefix(const std::string& registryName)
{
    std::optional<RegistryEntryRef> entry = getRegistryFromPrefix(registryName);
    return entry ? entry->get().entries : MessageEntries{};
}

std::optional<MessageId> getMessageComponents(std::string_view message)
{
    std::vector<std::string> fields;
    fields.reserve(4);
    bmcweb::split(fields, message, '.');
    if (fields.size() != 4)
    {
        return std::nullopt;
    }
    return MessageId{std::move(fields[0]), std::move(fields[1]),
                     std::move(fields[2]), std::move(fields[3])};
}

const Message* getMessageFromRegistry(const std::string& messageKey,
                                      std::span<const MessageEntry> registry)
{
    std::span<const MessageEntry>::iterator messageIt = std::ranges::find_if(
        registry, [&messageKey](const MessageEntry& messageEntry) {
            return std::strcmp(messageEntry.first, messageKey.c_str()) == 0;
        });
    if (messageIt != registry.end())
    {
        return &messageIt->second;
    }

    return nullptr;
}

const Message* getMessage(std::string_view messageID)
{
    // Redfish MessageIds are in the form
    // RegistryName.MajorVersion.MinorVersion.MessageKey, so parse it to find
    // the right Message
    std::vector<std::string> fields;
    fields.reserve(4);
    bmcweb::split(fields, messageID, '.');

    if (fields.size() != 4)
    {
        return nullptr;
    }

    const std::string& registryName = fields[0];
    const std::string& messageKey = fields[3];

    // Find the right registry and check it for the MessageKey
    return getMessageFromRegistry(messageKey,
                                  getLegacyRegistryFromPrefix(registryName));
}

const Message* formatMessage(std::string messageID)
{
    // Find the right registry and check it for the MessageKey
    size_t pos = messageID.find_last_of('.'); // Find the last comma
    std::string lastValue = (pos != std::string::npos)
                                ? messageID.substr(pos + 1)
                                : messageID; // Extract last value
    size_t pos1 = messageID.find(".");
    std::string registryName;
    if (pos != std::string::npos)
    {
        registryName =
            (pos1 != std::string::npos) ? messageID.substr(0, pos1) : messageID;
        std::string messageKey = lastValue;
        messageKey.erase(std::remove(messageKey.begin(), messageKey.end(), ' '),
                         messageKey.end());
        return getMessageFromRegistry(messageKey,
                                      getLegacyRegistryFromPrefix(registryName));
    }
    else
    {
        registryName = "OpenBMC";
        std::string messageKey = messageID;
        messageKey.erase(std::remove(messageKey.begin(), messageKey.end(), ' '),
                         messageKey.end());
        return getMessageFromRegistry(messageKey,
                                      getLegacyRegistryFromPrefix(registryName));
    }
}

} // namespace redfish::registries
