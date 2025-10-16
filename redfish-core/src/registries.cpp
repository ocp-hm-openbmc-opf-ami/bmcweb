// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors
#include "registries.hpp"

// We need the registries_selector pulled into some cpp part so that the
// registration hooks run.
// NOLINTNEXTLINE(misc-include-cleaner)
#include "registries_selector.hpp"
#include "str_utility.hpp"

#include <algorithm>
#include <cstring>
#include <functional>
#include <map>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace redfish::registries
{

auto allRegistries() -> std::map<std::string, RegistryEntry>&
{
    static std::map<std::string, RegistryEntry> registries;
    return registries;
}

auto getRegistryFromPrefix(const std::string& registryName)
    -> std::optional<RegistryEntryRef>
{
    auto& registries = allRegistries();
    if (auto it = registries.find(registryName); it != registries.end())
    {
        return std::ref(it->second);
    }

    return std::nullopt;
}

auto getRegistryMessagesFromPrefix(const std::string& registryName)
    -> MessageEntries
{
    auto registry = getRegistryFromPrefix(registryName);
    if (!registry)
    {
        return {};
    }

    return registry->get().entries;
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

std::optional<MessageId> getMessageComponents(std::string_view message)
{
    // Redfish Message are in the form
    // RegistryName.MajorVersion.MinorVersion.MessageKey
    std::vector<std::string> fields;
    fields.reserve(4);
    bmcweb::split(fields, message, '.');
    if (fields.size() != 4)
    {
        return std::nullopt;
    }

    return MessageId(std::move(fields[0]), std::move(fields[1]),
                     std::move(fields[2]), std::move(fields[3]));
}

const Message* getMessage(std::string_view messageID)
{
    std::optional<MessageId> msgComponents = getMessageComponents(messageID);
    if (!msgComponents)
    {
        return nullptr;
    }

    // Find the right registry and check it for the MessageKey
    return getMessageFromRegistry(
        msgComponents->messageKey,
        getRegistryMessagesFromPrefix(msgComponents->registryName));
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
        return getMessageFromRegistry(
            messageKey, getRegistryMessagesFromPrefix(registryName));
    }
    else
    {
        registryName = "OpenBMC";
        std::string messageKey = messageID;
        messageKey.erase(std::remove(messageKey.begin(), messageKey.end(), ' '),
                         messageKey.end());
        return getMessageFromRegistry(
            messageKey, getRegistryMessagesFromPrefix(registryName));
    }
}

} // namespace redfish::registries
