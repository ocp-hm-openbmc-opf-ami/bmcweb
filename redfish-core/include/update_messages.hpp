// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors
#pragma once

#include "registries.hpp"
#include "registries/update_message_registry.hpp"

#include <array>
#include <cstddef>
#include <string_view>

namespace redfish::messages
{

inline nlohmann::json::object_t updateSuccessful(std::string_view component,
                                                 std::string_view image)
{
    return registries::getLogFromRegistry(
        registries::update::header, registries::update::registry,
        static_cast<size_t>(registries::update::Index::updateSuccessful),
        std::to_array({component, image}));
}

} // namespace redfish::messages
