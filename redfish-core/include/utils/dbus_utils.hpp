// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors
#pragma once

#include "async_resp.hpp"
#include "dbus_singleton.hpp"
#include "dbus_utility.hpp"
#include "error_messages.hpp"
#include "logging.hpp"

#include <nlohmann/json.hpp>
#include <sdbusplus/asio/property.hpp>
#include <sdbusplus/message.hpp>
#include <sdbusplus/unpack_properties.hpp>

#include <memory>
#include <string_view>
#include <type_traits>
#include <variant>

namespace redfish
{
namespace dbus_utils
{

struct UnpackErrorPrinter
{
    void operator()(const sdbusplus::UnpackErrorReason reason,
                    const std::string& property) const noexcept
    {
        BMCWEB_LOG_ERROR(
            "DBUS property error in property: {}, reason: {}", property,
            static_cast<std::underlying_type_t<sdbusplus::UnpackErrorReason>>(
                reason));
    }
};

inline void populateJsonFromProperties(
    nlohmann::json& target,
    const dbus::utility::DBusPropertiesMap& propertiesList)
{
    for (const auto& [key, value] : propertiesList)
    {
        std::visit(
            [&target, &key](const auto& val) {
                using ValueType = std::decay_t<decltype(val)>;

                if constexpr (std::is_same_v<ValueType,
                                             sdbusplus::message::unix_fd>)
                {
                    return;
                }
                else
                {
                    if constexpr (std::is_same_v<ValueType, std::string>)
                    {
                        if (val.empty())
                        {
                            return;
                        }
                    }
                    target[key] = val;
                }
            },
            value);
    }
}

inline void populateJsonFromProperties(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const dbus::utility::DBusPropertiesMap& propertiesList)
{
    populateJsonFromProperties(asyncResp->res.jsonValue, propertiesList);
}

} // namespace dbus_utils

namespace details
{
void afterSetProperty(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& redfishPropertyName, const nlohmann::json& propertyValue,
    const boost::system::error_code& ec, const sdbusplus::message_t& msg);

void afterSetPropertyAction(const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                            const std::string& redfishActionName,
                            const std::string& redfishActionParameterName,
                            const boost::system::error_code& ec,
                            const sdbusplus::message_t& msg);
} // namespace details

template <typename PropertyType>
void setDbusProperty(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    std::string_view redfishPropertyName, std::string_view processName,
    const sdbusplus::message::object_path& path, std::string_view interface,
    std::string_view dbusProperty, const PropertyType& prop)
{
    std::string processNameStr(processName);
    std::string interfaceStr(interface);
    std::string dbusPropertyStr(dbusProperty);

    sdbusplus::message_t m = crow::connections::systemBus->new_method_call(
        processNameStr.c_str(), path.str.c_str(),
        "org.freedesktop.DBus.Properties", "Set");
    m.append(interfaceStr, dbusPropertyStr,
             std::variant<std::decay_t<PropertyType>>(prop));

    crow::connections::systemBus->async_send(
        m,
        [asyncResp, redfishPropertyNameStr = std::string{redfishPropertyName},
         jsonProp = nlohmann::json(prop)](const boost::system::error_code& ec,
                                          const sdbusplus::message_t& msg) {
            details::afterSetProperty(asyncResp, redfishPropertyNameStr,
                                      jsonProp, ec, msg);
        });
}

template <typename DbusPropertyType>
void setDbusPropertyAction(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    std::string_view processName, const sdbusplus::message::object_path& path,
    std::string_view interface, std::string_view dbusProperty,
    std::string_view redfishActionParameterName,
    std::string_view redfishActionName, const DbusPropertyType& prop)
{
    std::string processNameStr(processName);
    std::string interfaceStr(interface);
    std::string dbusPropertyStr(dbusProperty);

    sdbusplus::asio::setProperty(
        *crow::connections::systemBus, processNameStr, path.str, interfaceStr,
        dbusPropertyStr, prop,
        [asyncResp,
         redfishActionParameterName = std::string{redfishActionParameterName},
         jsonProp = nlohmann::json(prop),
         redfishActionNameStr = std::string{redfishActionName}](
            const boost::system::error_code& ec,
            const sdbusplus::message_t& msg) {
            details::afterSetPropertyAction(asyncResp, redfishActionNameStr,
                                            redfishActionParameterName, ec,
                                            msg);
        });
}

inline void populateJsonFromProperties(
    nlohmann::json& target,
    const dbus::utility::DBusPropertiesMap& propertiesList)
{
    for (const auto& [key, value] : propertiesList)
    {
        // _odata_id is an internal link hint, not a Redfish property
        if (key == "_odata_id")
        {
            continue;
        }

        std::visit(
            [&target, &key](const auto& val) {
                using T = std::decay_t<decltype(val)>;
                if constexpr (requires(nlohmann::json& j, const T& v) {
                                  j = v;
                              })
                {
                    if (key == "State" || key == "Health")
                    {
                        target["Status"][key] = val;
                    }
                    else
                    {
                        target[key] = val;
                    }
                }
            },
            value);
    }
}

inline void populateJsonFromProperties(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const dbus::utility::DBusPropertiesMap& propertiesList)
{
    populateJsonFromProperties(asyncResp->res.jsonValue, propertiesList);
}

} // namespace redfish
