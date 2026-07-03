// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors
#pragma once

#include "app.hpp"
#include "async_resp.hpp"
#include "dbus_utility.hpp"
#include "error_messages.hpp"
#include "generated/enums/resource.hpp"
#include "http_request.hpp"
#include "led.hpp"
#include "logging.hpp"
#include "query.hpp"
#include "registries/privilege_registry.hpp"
#include "utils/asset_utils.hpp"
#include "utils/chassis_utils.hpp"
#include "utils/dbus_utils.hpp"
#include "utils/json_utils.hpp"
#include "utils/time_utils.hpp"

#include <asm-generic/errno.h>

#include <boost/beast/http/field.hpp>
#include <boost/beast/http/verb.hpp>
#include <boost/system/error_code.hpp>
#include <boost/url/format.hpp>
#include <nlohmann/json.hpp>
#include <sdbusplus/unpack_properties.hpp>

#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace redfish
{

static constexpr std::array<std::string_view, 1> powerSupplyInterface = {
    "xyz.openbmc_project.PsuStatus"};

inline void updatePowerSupplyList(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& chassisId,
    const dbus::utility::MapperGetSubTreePathsResponse& powerSupplyPaths)
{
    nlohmann::json& powerSupplyList = asyncResp->res.jsonValue["Members"];
    powerSupplyList = nlohmann::json::array();
    for (const std::string& powerSupplyPath : powerSupplyPaths)
    {
        std::string powerSupplyName =
            sdbusplus::message::object_path(powerSupplyPath).filename();
        if (powerSupplyName.empty())
        {
            continue;
        }

        nlohmann::json item = nlohmann::json::object();
        item["@odata.id"] = boost::urls::format(
            "/redfish/v1/Chassis/{}/PowerSubsystem/PowerSupplies/{}", chassisId,
            powerSupplyName);

        powerSupplyList.emplace_back(std::move(item));
    }
    asyncResp->res.jsonValue["Members@odata.count"] = powerSupplyList.size();
}

inline void doPowerSupplyCollection(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& chassisId,
    const std::optional<std::string>& validChassisPath)
{
    if (!validChassisPath)
    {
        messages::resourceNotFound(asyncResp->res, "Chassis", chassisId);
        return;
    }

    asyncResp->res.addHeader(
        boost::beast::http::field::link,
        "</redfish/v1/JsonSchemas/PowerSupplyCollection/PowerSupplyCollection.json>; rel=describedby");
    asyncResp->res.jsonValue["@odata.type"] =
        json_util::odataType("PowerSupplyCollection");
    asyncResp->res.jsonValue["Name"] = "Power Supply Collection";
    asyncResp->res.jsonValue["@odata.id"] = boost::urls::format(
        "/redfish/v1/Chassis/{}/PowerSubsystem/PowerSupplies", chassisId);
    asyncResp->res.jsonValue["Description"] =
        "The collection of PowerSupply resource instances.";

    dbus::utility::getSubTreePaths(
        "/xyz/openbmc_project/power/power_supplies/", 0, powerSupplyInterface,
        [asyncResp, chassisId](
            const boost::system::error_code& ec,
            const dbus::utility::MapperGetSubTreePathsResponse& subtreePaths) {
            if (ec)
            {
                if (ec.value() != EBADR)
                {
                    BMCWEB_LOG_ERROR("DBUS response error{}", ec.value());
                    messages::internalError(asyncResp->res);
                }
                return;
            }

            updatePowerSupplyList(asyncResp, chassisId, subtreePaths);
        });
}

inline void handlePowerSupplyCollectionHead(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& chassisId)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }

    redfish::chassis_utils::getValidChassisPath(
        asyncResp, chassisId,
        [asyncResp,
         chassisId](const std::optional<std::string>& validChassisPath) {
            if (!validChassisPath)
            {
                messages::resourceNotFound(asyncResp->res, "Chassis",
                                           chassisId);
                return;
            }
            asyncResp->res.addHeader(
                boost::beast::http::field::link,
                "</redfish/v1/JsonSchemas/PowerSupplyCollection/PowerSupplyCollection.json>; rel=describedby");
        });
}

inline void handlePowerSupplyCollectionGet(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& chassisId)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }

    redfish::chassis_utils::getValidChassisPath(
        asyncResp, chassisId,
        std::bind_front(doPowerSupplyCollection, asyncResp, chassisId));
}

inline void requestRoutesPowerSupplyCollection(App& app)
{
    BMCWEB_ROUTE(app, "/redfish/v1/Chassis/<str>/PowerSubsystem/PowerSupplies/")
        .privileges(redfish::privileges::headPowerSupplyCollection)
        .methods(boost::beast::http::verb::head)(
            std::bind_front(handlePowerSupplyCollectionHead, std::ref(app)));

    BMCWEB_ROUTE(app, "/redfish/v1/Chassis/<str>/PowerSubsystem/PowerSupplies/")
        .privileges(redfish::privileges::getPowerSupplyCollection)
        .methods(boost::beast::http::verb::get)(
            std::bind_front(handlePowerSupplyCollectionGet, std::ref(app)));
}

inline bool checkPowerSupplyId(const std::string& powerSupplyPath,
                               const std::string& powerSupplyId)
{
    std::string powerSupplyName =
        sdbusplus::message::object_path(powerSupplyPath).filename();

    if (powerSupplyName.empty())
    {
        return false;
    }
    // Exact match: e.g. .../PSU1 == "PSU1"
    if (powerSupplyName == powerSupplyId)
    {
        return true;
    }
    // Suffix match: e.g. .../SOLUM_CO_IS162F22_PSU1 -> extract "PSU1" after
    // last '_'
    size_t pos = powerSupplyName.rfind('_');
    return pos != std::string::npos &&
           powerSupplyName.substr(pos + 1) == powerSupplyId;
}

inline void getValidPowerSupplyPath(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& powerSupplyId,
    std::function<void(const std::string& powerSupplyPath)>&& callback)
{
    dbus::utility::getSubTreePaths(
        "/xyz/openbmc_project/power/power_supplies/", 0, powerSupplyInterface,
        [asyncResp, powerSupplyId, callback{std::move(callback)}](
            const boost::system::error_code& ec,
            const dbus::utility::MapperGetSubTreePathsResponse& subtreePaths) {
            if (ec)
            {
                if (ec.value() != EBADR)
                {
                    BMCWEB_LOG_ERROR(
                        "DBUS response error for getAssociatedSubTreePaths{}",
                        ec.value());
                    messages::internalError(asyncResp->res);
                    return;
                }
                messages::resourceNotFound(asyncResp->res, "PowerSupplies",
                                           powerSupplyId);
                return;
            }

            for (const std::string& path : subtreePaths)
            {
                if (checkPowerSupplyId(path, powerSupplyId))
                {
                    callback(path);
                    return;
                }
            }

            if (!subtreePaths.empty())
            {
                BMCWEB_LOG_WARNING("Power supply not found: {}", powerSupplyId);
                messages::resourceNotFound(asyncResp->res, "PowerSupplies",
                                           powerSupplyId);
                return;
            }
        });
}

inline void getPowerSupplyState(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& service, const std::string& path)
{
    dbus::utility::getProperty<bool>(
        service, path, "xyz.openbmc_project.Inventory.Item", "Present",
        [asyncResp](const boost::system::error_code& ec, const bool value) {
            if (ec)
            {
                if (ec.value() != EBADR)
                {
                    BMCWEB_LOG_ERROR("DBUS response error for State {}",
                                     ec.value());
                    messages::internalError(asyncResp->res);
                }
                return;
            }

            if (!value)
            {
                asyncResp->res.jsonValue["Status"]["State"] =
                    resource::State::Absent;
            }
        });
}

inline void getPowerSupplyHealth(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& service, const std::string& path)
{
    dbus::utility::getProperty<bool>(
        service, path, "xyz.openbmc_project.State.Decorator.OperationalStatus",
        "functional",
        [asyncResp](const boost::system::error_code& ec, const bool value) {
            if (ec)
            {
                if (ec.value() != EBADR)
                {
                    BMCWEB_LOG_ERROR("DBUS response error for Health {}",
                                     ec.value());
                    messages::internalError(asyncResp->res);
                }
                return;
            }

            if (!value)
            {
                asyncResp->res.jsonValue["Status"]["Health"] =
                    resource::Health::Critical;
            }
        });
}

inline void getPowerSupplyAsset(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& powerSupplyId)
{
    constexpr std::array<std::string_view, 1> inventoryInterface = {
        "xyz.openbmc_project.Inventory.Item.PowerSupply"};

    dbus::utility::getSubTreePaths(
        "/xyz/openbmc_project/inventory", 0, inventoryInterface,
        [asyncResp, powerSupplyId](
            const boost::system::error_code& ec,
            const dbus::utility::MapperGetSubTreePathsResponse& subtreePaths) {
            if (ec)
            {
                if (ec.value() != EBADR)
                {
                    BMCWEB_LOG_ERROR("DBUS response error for Asset {}",
                                     ec.value());
                    messages::internalError(asyncResp->res);
                }
                return;
            }

            for (const std::string& path : subtreePaths)
            {
                if (checkPowerSupplyId(path, powerSupplyId))
                {
                    dbus::utility::getAllProperties(
                        "xyz.openbmc_project.EntityManager", path,
                        "xyz.openbmc_project.Inventory.Decorator.Asset",
                        [asyncResp,
                         path](const boost::system::error_code& ec2,
                               const dbus::utility::DBusPropertiesMap&
                                   propertiesList) {
                            if (ec2)
                            {
                                if (ec2.value() != EBADR)
                                {
                                    BMCWEB_LOG_ERROR(
                                        "DBUS response error for Asset {}",
                                        ec2.value());
                                    messages::internalError(asyncResp->res);
                                }
                                return;
                            }

                            asset_utils::extractAssetInfo(
                                asyncResp, ""_json_pointer, propertiesList,
                                true);

                            const std::string* buildDate = nullptr;

                            const bool success =
                                sdbusplus::unpackPropertiesNoThrow(
                                    dbus_utils::UnpackErrorPrinter(),
                                    propertiesList, "BuildDate", buildDate);

                            if (!success)
                            {
                                messages::internalError(asyncResp->res);
                                return;
                            }

                            if (buildDate != nullptr)
                            {
                                time_utils::productionDateReport(asyncResp->res,
                                                                 *buildDate);
                            }
                        });
                    return;
                }
            }
        });
}

inline void getPSUmonitorData(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& service, const std::string& path)
{
    sdbusplus::asio::getAllProperties(
        *crow::connections::systemBus, service, path,
        "xyz.openbmc_project.PsuStatus",
        [asyncResp](const boost::system::error_code& ec,
                    const std::vector<
                        std::pair<std::string, dbus::utility::DbusVariantType>>&
                        propertiesList) {
            if (ec)
            {
                return;
            }
            const std::string* efficiencyRatings = nullptr;
            const std::string* firmwareVersion = nullptr;
            const std::string* inputNominalVoltageType = nullptr;
            const std::string* plugType = nullptr;
            const std::string* powerSupplyType = nullptr;
            const std::string* sparePartNumber = nullptr;
            const std::string* status = nullptr;

            const uint8_t* inputRange = nullptr;

            const uint64_t* powerCapacityWatts = nullptr;

            const std::vector<std::string>* outputRails = nullptr;

            const bool success = sdbusplus::unpackPropertiesNoThrow(
                dbus_utils::UnpackErrorPrinter(), propertiesList,
                "EfficiencyRatings", efficiencyRatings, "FirmwareVersion",
                firmwareVersion, "InputNominalVoltageType",
                inputNominalVoltageType, "PlugType", plugType,
                "PowerSupplyType", powerSupplyType, "SparePartNumber",
                sparePartNumber, "PowerCapacityWatts", powerCapacityWatts,
                "OutputRails", outputRails, "PSUStatus", status, "InputRanges",
                inputRange);

            if (!success)
            {
                messages::internalError(asyncResp->res);
                return;
            }

            if (efficiencyRatings)
            {
                asyncResp->res.jsonValue["EfficiencyRatings"] =
                    nlohmann::json::array();
                asyncResp->res.jsonValue["EfficiencyRatings"].push_back(
                    {{"EfficiencyPercent", std::stoi(*efficiencyRatings)}});
            }

            if (firmwareVersion)
            {
                asyncResp->res.jsonValue["FirmwareVersion"] = *firmwareVersion;
            }

            if (plugType)
            {
                asyncResp->res.jsonValue["PlugType"] = *plugType;
            }

            if (powerSupplyType)
            {
                asyncResp->res.jsonValue["PowerSupplyType"] = *powerSupplyType;
            }

            if (sparePartNumber)
            {
                asyncResp->res.jsonValue["SparePartNumber"] = *sparePartNumber;
            }

            if (powerCapacityWatts)
            {
                asyncResp->res.jsonValue["PowerCapacityWatts"] =
                    *powerCapacityWatts;
            }

            if (inputNominalVoltageType)
            {
                asyncResp->res.jsonValue["InputRanges"] =
                    nlohmann::json::array();
                asyncResp->res.jsonValue["InputRanges"].push_back(
                    {{"NominalVoltageType", *inputNominalVoltageType}});
            }

            if (outputRails)
            {
                nlohmann::json outputRailsJson = nlohmann::json::array();

                for (const std::string& element : *outputRails)
                {
                    nlohmann::json railValues;

                    if (element == "12v")
                    {
                        railValues["NominalVoltage"] = 12;
                        railValues["PhysicalContext"] = "StorageDevice";
                    }
                    else if (element == "1.8v")
                    {
                        railValues["NominalVoltage"] = 1.8;
                        railValues["PhysicalContext"] = "SystemBoard";
                    }
                    else if (element == "3v")
                    {
                        railValues["NominalVoltage"] = 3;
                        railValues["PhysicalContext"] = "SystemBoard";
                    }
                    else if (element == "5v")
                    {
                        railValues["NominalVoltage"] = 5;
                        railValues["PhysicalContext"] = "SystemBoard";
                    }

                    if (!railValues.empty())
                    {
                        outputRailsJson.push_back(railValues);
                    }
                }

                asyncResp->res.jsonValue["OutputRails"] =
                    std::move(outputRailsJson);
            }
            if (status)
            {
                if ((*status) == "StandbyOffline")
                {
                    asyncResp->res.jsonValue["Status"]["State"] =
                        resource::State::StandbyOffline;
                }
            }
            if (inputRange)
            {
                asyncResp->res.jsonValue["Oem"]["Ami"]["@odata.type"] =
                    json_util::odataType("AmiPowerSupply");
                asyncResp->res.jsonValue["Oem"]["Ami"]["InputVoltageValue"] =
                    *inputRange;
            }
        });
}

inline void getPowerSupplyFirmwareVersion(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& service, const std::string& path)
{
    dbus::utility::getProperty<std::string>(
        service, path, "xyz.openbmc_project.Software.Version", "Version",
        [asyncResp](const boost::system::error_code& ec,
                    const std::string& value) {
            if (ec)
            {
                if (ec.value() != EBADR)
                {
                    BMCWEB_LOG_ERROR(
                        "DBUS response error for FirmwareVersion {}",
                        ec.value());
                    messages::internalError(asyncResp->res);
                }
                return;
            }
            asyncResp->res.jsonValue["FirmwareVersion"] = value;
        });
}

inline void getPowerSupplyLocation(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& service, const std::string& path)
{
    dbus::utility::getProperty<std::string>(
        service, path, "xyz.openbmc_project.Inventory.Decorator.LocationCode",
        "LocationCode",
        [asyncResp](const boost::system::error_code& ec,
                    const std::string& value) {
            if (ec)
            {
                if (ec.value() != EBADR)
                {
                    BMCWEB_LOG_ERROR("DBUS response error for Location {}",
                                     ec.value());
                    messages::internalError(asyncResp->res);
                }
                return;
            }
            asyncResp->res
                .jsonValue["Location"]["PartLocation"]["ServiceLabel"] = value;
        });
}

inline void handleGetEfficiencyResponse(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const boost::system::error_code& ec, uint32_t value)
{
    if (ec)
    {
        if (ec.value() != EBADR)
        {
            BMCWEB_LOG_ERROR("DBUS response error for DeratingFactor {}",
                             ec.value());
            messages::internalError(asyncResp->res);
        }
        return;
    }
    // The PDI default value is 0, if it hasn't been set leave off
    if (value == 0)
    {
        return;
    }

    nlohmann::json::array_t efficiencyRatings;
    nlohmann::json::object_t efficiencyPercent;
    efficiencyPercent["EfficiencyPercent"] = value;
    efficiencyRatings.emplace_back(std::move(efficiencyPercent));
    asyncResp->res.jsonValue["EfficiencyRatings"] =
        std::move(efficiencyRatings);
}

inline void handlePowerSupplyAttributesSubTreeResponse(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const boost::system::error_code& ec,
    const dbus::utility::MapperGetSubTreeResponse& subtree)
{
    if (ec)
    {
        if (ec.value() != EBADR)
        {
            BMCWEB_LOG_ERROR("DBUS response error for EfficiencyPercent {}",
                             ec.value());
            messages::internalError(asyncResp->res);
        }
        return;
    }

    if (subtree.empty())
    {
        BMCWEB_LOG_DEBUG("Can't find Power Supply Attributes!");
        return;
    }

    if (subtree.size() != 1)
    {
        BMCWEB_LOG_ERROR(
            "Unexpected number of paths returned by getSubTree: {}",
            subtree.size());
        messages::internalError(asyncResp->res);
        return;
    }

    const auto& [path, serviceMap] = *subtree.begin();
    const auto& [service, interfaces] = *serviceMap.begin();
    dbus::utility::getProperty<uint32_t>(
        service, path, "xyz.openbmc_project.Control.PowerSupplyAttributes",
        "DeratingFactor",
        [asyncResp](const boost::system::error_code& ec1, uint32_t value) {
            handleGetEfficiencyResponse(asyncResp, ec1, value);
        });
}

inline void getEfficiencyPercent(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    constexpr std::array<std::string_view, 1> efficiencyIntf = {
        "xyz.openbmc_project.Control.PowerSupplyAttributes"};

    dbus::utility::getSubTree(
        "/xyz/openbmc_project", 0, efficiencyIntf,
        [asyncResp](const boost::system::error_code& ec,
                    const dbus::utility::MapperGetSubTreeResponse& subtree) {
            handlePowerSupplyAttributesSubTreeResponse(asyncResp, ec, subtree);
        });
}

inline void doPowerSupplyGet(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& chassisId, const std::string& powerSupplyId,
    const std::optional<std::string>& validChassisPath)
{
    if (!validChassisPath)
    {
        messages::resourceNotFound(asyncResp->res, "Chassis", chassisId);
        return;
    }

    // Get the correct Path and Service that match the input parameters
    getValidPowerSupplyPath(
        asyncResp, powerSupplyId,
        [asyncResp, chassisId,
         powerSupplyId](const std::string& powerSupplyPath) {
            asyncResp->res.addHeader(
                boost::beast::http::field::link,
                "</redfish/v1/JsonSchemas/PowerSupply/PowerSupply.json>; rel=describedby");
            asyncResp->res.jsonValue["@odata.type"] =
                json_util::odataType("PowerSupply");
            std::string powerSupplyName = powerSupplyId;

            asyncResp->res.jsonValue["Name"] = std::move(powerSupplyName);
            asyncResp->res.jsonValue["Id"] = powerSupplyId;
            asyncResp->res.jsonValue["@odata.id"] = boost::urls::format(
                "/redfish/v1/Chassis/{}/PowerSubsystem/PowerSupplies/{}",
                chassisId, powerSupplyId);

            asyncResp->res.jsonValue["Status"]["State"] =
                resource::State::Enabled;
            asyncResp->res.jsonValue["Status"]["Health"] = resource::Health::OK;

            dbus::utility::getDbusObject(
                powerSupplyPath, powerSupplyInterface,
                [asyncResp, powerSupplyPath,
                 powerSupplyId](const boost::system::error_code& ec,
                                const dbus::utility::MapperGetObject& object) {
                    if (ec || object.empty())
                    {
                        messages::internalError(asyncResp->res);
                        return;
                    }

                    std::string PSUDecoratorpath =
                        "/xyz/openbmc_project/State/Decorator/" +
                        powerSupplyId + "_OperationalStatus";

                    getPowerSupplyState(asyncResp, object.begin()->first,
                                        powerSupplyPath);
                    getPowerSupplyHealth(asyncResp,
                                         "xyz.openbmc_project.PSUSensor",
                                         PSUDecoratorpath);
                    getPowerSupplyAsset(asyncResp, powerSupplyId);
                    getPSUmonitorData(asyncResp, object.begin()->first,
                                      powerSupplyPath);
                    getPowerSupplyFirmwareVersion(
                        asyncResp, object.begin()->first, powerSupplyPath);
                    getPowerSupplyLocation(asyncResp, object.begin()->first,
                                           powerSupplyPath);
                });

            getEfficiencyPercent(asyncResp);
            getLocationIndicatorActive(asyncResp, powerSupplyPath);
        });
}

inline void handlePowerSupplyHead(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& chassisId, const std::string& powerSupplyId)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }

    redfish::chassis_utils::getValidChassisPath(
        asyncResp, chassisId,
        [asyncResp, chassisId,
         powerSupplyId](const std::optional<std::string>& validChassisPath) {
            if (!validChassisPath)
            {
                messages::resourceNotFound(asyncResp->res, "Chassis",
                                           chassisId);
                return;
            }

            // Get the correct Path and Service that match the input parameters
            getValidPowerSupplyPath(
                asyncResp, powerSupplyId, [asyncResp](const std::string&) {
                    asyncResp->res.addHeader(
                        boost::beast::http::field::link,
                        "</redfish/v1/JsonSchemas/PowerSupply/PowerSupply.json>; rel=describedby");
                });
        });
}

inline void handlePowerSupplyGet(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& chassisId, const std::string& powerSupplyId)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }

    redfish::chassis_utils::getValidChassisPath(
        asyncResp, chassisId,
        std::bind_front(doPowerSupplyGet, asyncResp, chassisId, powerSupplyId));
}

inline void doPatchPowerSupply(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const bool locationIndicatorActive, const std::string& powerSupplyPath)
{
    setLocationIndicatorActive(asyncResp, powerSupplyPath,
                               locationIndicatorActive);
}

inline void handlePowerSupplyPatch(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& chassisId, const std::string& powerSupplyId)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }

    std::optional<bool> locationIndicatorActive;
    if (!json_util::readJsonPatch(                             //
            req, asyncResp->res,                               //
            "LocationIndicatorActive", locationIndicatorActive //
            ))
    {
        return;
    }

    if (locationIndicatorActive)
    {
        redfish::chassis_utils::getValidChassisPath(
            asyncResp, chassisId,
            [asyncResp, chassisId, powerSupplyId, locationIndicatorActive](
                const std::optional<std::string>& validChassisPath) {
                if (!validChassisPath)
                {
                    messages::resourceNotFound(asyncResp->res, "Chassis",
                                               chassisId);
                    return;
                }

                // Get the correct power supply Path that matches the input
                // parameters.
                getValidPowerSupplyPath(
                    asyncResp, powerSupplyId,
                    std::bind_front(doPatchPowerSupply, asyncResp,
                                    *locationIndicatorActive));
            });
    }
}

inline void requestRoutesPowerSupply(App& app)
{
    BMCWEB_ROUTE(
        app, "/redfish/v1/Chassis/<str>/PowerSubsystem/PowerSupplies/<str>/")
        .privileges(redfish::privileges::headPowerSupply)
        .methods(boost::beast::http::verb::head)(
            std::bind_front(handlePowerSupplyHead, std::ref(app)));

    BMCWEB_ROUTE(
        app, "/redfish/v1/Chassis/<str>/PowerSubsystem/PowerSupplies/<str>/")
        .privileges(redfish::privileges::getPowerSupply)
        .methods(boost::beast::http::verb::get)(
            std::bind_front(handlePowerSupplyGet, std::ref(app)));

    BMCWEB_ROUTE(
        app, "/redfish/v1/Chassis/<str>/PowerSubsystem/PowerSupplies/<str>/")
        .privileges(redfish::privileges::patchPowerSupply)
        .methods(boost::beast::http::verb::patch)(
            std::bind_front(handlePowerSupplyPatch, std::ref(app)));
}

} // namespace redfish
