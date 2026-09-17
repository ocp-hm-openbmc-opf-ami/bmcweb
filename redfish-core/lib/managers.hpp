// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors
// SPDX-FileCopyrightText: Copyright 2018 Intel Corporation
#pragma once

#include "bmcweb_config.h"

#include "app.hpp"
#include "async_resp.hpp"
#include "dbus_singleton.hpp"
#include "dbus_utility.hpp"
#include "error_messages.hpp"
#include "generated/enums/action_info.hpp"
#include "generated/enums/manager.hpp"
#include "generated/enums/resource.hpp"
#include "http_request.hpp"
#include "logging.hpp"
#include "managers_header.hpp"
#include "persistent_data.hpp"
#include "query.hpp"
#include "redfish.hpp"
#include "redfish_util.hpp"
#include "registries/privilege_registry.hpp"
#include "update_service.hpp"
#include "utils/dbus_utils.hpp"
#include "utils/etag_utils.hpp"
#include "utils/json_utils.hpp"
#include "utils/manager_utils.hpp"
#include "utils/service_utils.hpp"
#include "utils/sw_utils.hpp"
#include "utils/systemd_utils.hpp"
#include "utils/time_utils.hpp"

#include <systemd/sd-bus.h>

#include <boost/asio/post.hpp>
#include <boost/beast/http/status.hpp>
#include <boost/beast/http/verb.hpp>
#include <boost/container/flat_map.hpp>
#include <boost/container/flat_set.hpp>
#include <fcntl.h>
#include <linux/serial.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <boost/date_time.hpp>
#include <boost/system/error_code.hpp>
#include <boost/url/format.hpp>
#include <boost/url/url.hpp>
#include <event_service_manager.hpp>
#include <nlohmann/json.hpp>
#include <sdbusplus/asio/property.hpp>
#include <sdbusplus/message.hpp>
#include <sdbusplus/message/native_types.hpp>
#include <sdbusplus/unpack_properties.hpp>
#include <task.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <format>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <ranges>
#include <string>
#include <string_view>
#include <utility>
#include <variant>

namespace redfish
{

inline std::string getBMCUpdateServiceName()
{
    if constexpr (BMCWEB_REDFISH_UPDATESERVICE_USE_DBUS)
    {
        return "xyz.openbmc_project.Software.Manager";
    }
    return "xyz.openbmc_project.Software.BMC.Updater";
}
inline std::string getBMCUpdateServicePath()
{
    if constexpr (BMCWEB_REDFISH_UPDATESERVICE_USE_DBUS)
    {
        return "/xyz/openbmc_project/software/bmc";
    }
    return "/xyz/openbmc_project/software";
}

inline void setBMCTransition(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& transitionValue)
{
    // Set success before the async call because the BMC may start
    // rebooting immediately, causing the D-Bus reply to never arrive.
    (void)asyncResp;
    sdbusplus::asio::setProperty(
        *crow::connections::systemBus, "xyz.openbmc_project.State.BMC",
        "/xyz/openbmc_project/state/bmc0", "xyz.openbmc_project.State.BMC",
        "RequestedBMCTransition", transitionValue,
        [asyncResp](const boost::system::error_code& ec) {
            if (ec)
            {
                BMCWEB_LOG_ERROR("[doBMCRestart] D-Bus error (may be expected "
                                 "during reboot): {}",
                                 ec.message());
                return;
            }
        });
}

/**
 * Function reboots the BMC.
 *
 * @param[in] asyncResp - Shared pointer for completing asynchronous calls
 */
constexpr const char* MANAGER_DBUS_PROPERTY_IFACE =
    "org.freedesktop.DBus.Properties";
constexpr const char* consoleDbusInterface = "xyz.openbmc_project.Console.UART";

constexpr const char* consoleDbusService =
    "xyz.openbmc_project.Console.default";
constexpr const char* consoleDbusObject =
    "/xyz/openbmc_project/console/default";

// for dual host system, use different dbus service and object for console
constexpr const char* console1DbusService = "xyz.openbmc_project.Console.host1";
constexpr const char* console1DbusObject = "/xyz/openbmc_project/console/host1";

// Service manager names for obmc-console instances (encoded: '-'->_2d,
// '@'->_40)
constexpr const char* consoleServiceName = "obmc_2dconsole_40default";
constexpr const char* console1ServiceName = "obmc_2dconsole_40host1";

// In dual-node mode, the correct obmc-console@ tty service is resolved
// dynamically via getManagedObjects on the Service.Manager (supporting
// both LPC ttyS13/ttyS3 and eSPI ttyVUART0/ttyVUART1 boards).

using namespace std;
using managerPropertyValue = std::variant<uint8_t, uint16_t, std::string,
                                          std::vector<std::string>, bool>;
/**
 * Function to create the reboot status task
 *
 * @param[in] asyncResp - Shared pointer for completing asynchronous call
 * @param[in] payload - Double pointer to get the task Data
 */
inline void createTimeOutTask(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    task::Payload&& payload, uint64_t timeDiff)
{
    BMCWEB_LOG_ERROR("do Task creartion");
    sdbusplus::message::object_path objPath;
    const std::uint64_t* timeOutValue = nullptr;

    std::shared_ptr<task::TaskData> task = task::TaskData::createTask(
        [&timeOutValue,
         timeDiff](boost::system::error_code ec, sdbusplus::message_t& msg,
                   const std::shared_ptr<task::TaskData>& taskData) {
            if (ec)
            {
                taskData->messages.emplace_back(messages::internalError());
                taskData->state = "Cancelled";
                return task::completed;
            }

            std::string iface;
            dbus::utility::DBusPropertiesMap values;

            std::string index = std::to_string(taskData->index);

            msg.read(iface, values);

            if (iface == "xyz.openbmc_project.State.BMC")
            {
                for (const auto& property : values)
                {
                    if (property.first == "TimeOut")
                    {
#ifdef ONETREE_RTP
                        redfish::taskservice::setTaskState(
                            "Completed", static_cast<size_t>(std::stoi(index)));
#endif
                        taskData->messages.emplace_back(
                            messages::taskCompletedOK(index));
                        taskData->state = "Completed";
                        taskData->timer.cancel();
                        syslog(LOG_INFO, "BMC Reboot Task Completed\r\n");
                        return task::completed;
                    }
                    else
                    {
                        if (timeDiff == 0xFFFFFFFF)
                        {
#ifdef ONETREE_RTP
                            redfish::taskservice::setTaskState(
                                "Completed",
                                static_cast<size_t>(std::stoi(index)));
#endif
                            taskData->state = "Completed";
                            taskData->messages.emplace_back(
                                messages::taskCompletedOK(index));
                            taskData->timer.cancel();
                            syslog(LOG_INFO,
                                   "BMC Immediate Reboot Task Completed \r\n");
                            return task::completed;
                        }
                        else
                        {
#ifdef ONETREE_RTP
                            redfish::taskservice::setTaskState(
                                "Pending",
                                static_cast<size_t>(std::stoi(index)));
#endif
                            taskData->state = "Pending";
                            taskData->messages.emplace_back(
                                messages::taskPaused(index));
                            syslog(LOG_INFO, "BMC Reboot Task Pending\r\n");
                            return !task::completed;
                        }
                    }
                }
            }
            return !task::completed;
        },
        "type='signal',interface='org.freedesktop.DBus.Properties',"
        "member='PropertiesChanged', path='/xyz/openbmc_project/state/bmc0'");
    if (timeDiff == 0xFFFFFFFF)
    {
        task->startTimer(std::chrono::seconds(1));
    }
    else
    {
        task->startTimer(std::chrono::minutes(timeDiff));
    }
    task->populateResp(asyncResp->res);
    task->payload.emplace(std::move(payload));
}

/**
 * Function get the RequestedBMCTransition Property Value
 *
 * @param[in] servicePath - servicePath of the Property
 * @param[in] objectPath - objectPath of the Property
 * @param[in] interface - interface of the Property
 * @param[in] propertyName - propertyName of the Property
 */
inline const managerPropertyValue getProperty(
    const std::string& servicePath, const std::string& objectPath,
    const std::string& interface, const std::string& propertyName)
{
    managerPropertyValue value{};

    auto b = sdbusplus::bus::new_default_system();
    auto method = b.new_method_call(servicePath.c_str(), objectPath.c_str(),
                                    MANAGER_DBUS_PROPERTY_IFACE, "Get");

    method.append(interface, propertyName);
    auto reply = b.call(method);
    reply.read(value);
    return value;
}

inline void doBMCGracefulRestart(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    setBMCTransition(asyncResp,
                     "xyz.openbmc_project.State.BMC.Transition.Reboot");
}

inline void doBMCForceRestart(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    setBMCTransition(asyncResp,
                     "xyz.openbmc_project.State.BMC.Transition.HardReboot");
}

/**
 * Fun to choose the resetType for the reset action
 *
 * @param[in] asyncResp - Shared pointer for completing asynchronous calls
 * @param[in] resetType - string for completing reboot*/

inline void resetOperation(const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                           const std::string& resetType)
{
    if (resetType == "GracefulRestart")
    {
        std::string alertMessageId = "Alert:" + resetType;
        EventServiceManager::getInstance().alertSystem(alertMessageId);
        BMCWEB_LOG_ERROR("Proceeding with", resetType);
        doBMCGracefulRestart(asyncResp);
        return;
    }
    if (resetType == "ForceRestart")
    {
        std::string alertMessageId = "Alert:" + resetType;
        EventServiceManager::getInstance().alertSystem(alertMessageId);
        BMCWEB_LOG_ERROR("Proceeding with", resetType);
        doBMCForceRestart(asyncResp);
        return;
    }
    BMCWEB_LOG_ERROR("Invalid property value for ResetType:", resetType);
    messages::actionParameterNotSupported(asyncResp->res, resetType,
                                          "ResetType");

    return;
}

/**
 * Func give the timeout value in seconds
 *
 * @param[in] posixTime_1 - MaintenanceWindowStarTime converted to posixtime
 * @param[in] redfishDateTimeOffset - Current BMC Timezone
 */
inline uint64_t differenceTime(boost::posix_time::ptime posixTime_1,
                               std::string& redfishDateTimeOffset)
{
    uint64_t durSecs;

    std::stringstream stream2(redfishDateTimeOffset);
    boost::posix_time::ptime posixTime_2;
    // Facet gets deleted with the stringsteam
    auto ifc2 = std::make_unique<boost::local_time::local_time_input_facet>(
        "%Y-%m-%d %H:%M:%S%F %ZP");
    stream2.imbue(std::locale(stream2.getloc(), ifc2.release()));
    boost::local_time::local_date_time ldt2(boost::local_time::not_a_date_time);
    posixTime_2 = ldt2.utc_time();

    if (stream2 >> ldt2)
    {
        posixTime_2 = ldt2.utc_time();
    }

    boost::posix_time::time_duration dur = posixTime_1 - posixTime_2;
    durSecs = static_cast<uint64_t>(dur.total_seconds());
    return durSecs;
}

/**
 * Function sets the timeOut value for the BMC Transitin Timer
 *
 * @param[in] asyncResp - Shared pointer for completing asynchronous calls
 * @param[in] timeOut - Timer input in Seconds
 */

inline void setTimer(const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                     const uint64_t timeOut)
{
    crow::connections::systemBus->async_method_call(
        [asyncResp](const boost::system::error_code ec) {
            if (ec)
            {
                messages::internalError(asyncResp->res);
            }
        },
        "xyz.openbmc_project.State.BMC", "/xyz/openbmc_project/state/bmc0",
        "org.freedesktop.DBus.Properties", "Set",
        "xyz.openbmc_project.State.BMC", "TimeOut",
        dbus::utility::DbusVariantType(timeOut));
}
/**
 * ManagerResetAction handles POST method request.
 * Analyzes POST body before sending Reset (Reboot) request data to D-Bus.
 * OpenBMC supports ResetType "GracefulRestart" and "ForceRestart".
 */
inline void handleManagerResetAction(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& managerId)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    if (managerId != BMCWEB_REDFISH_MANAGER_URI_NAME)
    {
        messages::resourceNotFound(asyncResp->res, "Manager", managerId);
        return;
    }

    BMCWEB_LOG_ERROR("Post Manager Reset.");

    std::string servicePath = "xyz.openbmc_project.State.BMC";
    std::string interface = "xyz.openbmc_project.State.BMC";
    std::string objectPath = "/xyz/openbmc_project/state/bmc0";
    std::string propName = "RequestedBMCTransition";

    std::string resetType;
    std::optional<std::string> operationApplyTime;
    std::optional<std::string> maintenanceWindowStartTime;
    std::string startTime;

    // Current BMC Timezone
    std::string redfishDateTimeOffset =
        redfish::time_utils::getDateTimeOffsetNow().first;

    task::Payload payload(req);

    if (!json_util::readJsonAction(                                  //
            req, asyncResp->res,                                     //
            "ResetType", resetType,                                  //
            "OperationApplyTime", operationApplyTime,                //
            "MaintenanceWindowStartTime", maintenanceWindowStartTime //
            ))
    {
        return;
    }

    // To provide as a stringstream object
    if (maintenanceWindowStartTime)
    {
        startTime = *maintenanceWindowStartTime;
    }

    if ((resetType == "GracefulRestart" || resetType == "ForceRestart") &&
        !operationApplyTime && !maintenanceWindowStartTime)
    {
        setTimer(asyncResp, 0);
        resetOperation(asyncResp, resetType);
        return;
    }

    if (operationApplyTime == "Immediate")
    {
        BMCWEB_LOG_ERROR(" Reboot Immediately");
        if (!(maintenanceWindowStartTime))
        {
            createTimeOutTask(asyncResp, std::move(payload), 0xFFFFFFFF);
            syslog(LOG_INFO, "BMC Immediate Reboot Task Completed\r\n");
            resetOperation(asyncResp, resetType);
            return;
        }
        else
        {
            BMCWEB_LOG_ERROR("Invalid Property for Immediate reboot");
            messages::actionParameterNotSupported(
                asyncResp->res, "MaintenanceWindowStartTime", "Immediate");
            return;
        }
    }

    else if (operationApplyTime == "AtMaintenanceWindowStart")
    {
        if (maintenanceWindowStartTime)
        {
            if (maintenanceWindowStartTime <= redfishDateTimeOffset)
            {
                BMCWEB_LOG_ERROR(
                    "maintenanceWindowStartTime is less than the BMCTime");
                messages::propertyValueIncorrect(
                    asyncResp->res, "AtMaintenanceWindowStartTime", startTime);
                return;
            }

            std::stringstream stream1(startTime);
            boost::posix_time::ptime posixTime_1;

            // Facet gets deleted with the stringsteam
            auto ifc1 =
                std::make_unique<boost::local_time::local_time_input_facet>(
                    "%Y-%m-%d %H:%M:%S%F %ZP");
            stream1.imbue(std::locale(stream1.getloc(), ifc1.release()));
            boost::local_time::local_date_time ldt1(
                boost::local_time::not_a_date_time);

            if (stream1 >> ldt1)
            {
                posixTime_1 = ldt1.utc_time();
            }

            else
            {
                BMCWEB_LOG_ERROR("MaintenanceWindowStartTime Format Error");
                messages::propertyValueFormatError(
                    asyncResp->res, startTime, "MaintenanceWindowStartTime");
                return;
            }

            // Difference Time of BMCTime & MaintenanceWindowStartTime
            uint64_t timeOut =
                differenceTime(posixTime_1, redfishDateTimeOffset);

            setTimer(asyncResp, timeOut);
            createTimeOutTask(asyncResp, std::move(payload), timeOut);
            resetOperation(asyncResp, resetType);
            return;
        }

        else
        {
            BMCWEB_LOG_ERROR("Missing Property AtMaintenanceWindowStartTime");
            messages::actionParameterMissing(asyncResp->res, "Reset",
                                             "AtMaintenanceWindowStartTime");
            return;
        }
    }
}
/**
 * Function handles ResetToDefaults POST method request.
 *
 * Analyzes POST body message and factory resets BMC by calling
 * BMC code updater factory reset followed by a BMC reboot.
 *
 * BMC code updater factory reset wipes the whole BMC read-write
 * filesystem which includes things like the network settings.
 *
 * OpenBMC only supports ResetType "ResetAll".
 */
inline void handleManagerResetToDefaultsAction(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& managerId)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    if (managerId != BMCWEB_REDFISH_MANAGER_URI_NAME)
    {
        messages::resourceNotFound(asyncResp->res, "Manager", managerId);
        return;
    }
    std::string resetType;

    if (!json_util::readJsonAction(req, asyncResp->res, "ResetType", resetType))
    {
        BMCWEB_LOG_DEBUG("Missing property ResetType.");

        messages::actionParameterMissing(asyncResp->res, "ResetToDefaults",
                                         "ResetType");
        return;
    }

    if (resetType != "ResetAll")
    {
        messages::actionParameterNotSupported(asyncResp->res, resetType,
                                              "ResetType");
        return;
    }
    for (const std::shared_ptr<task::TaskData>& task : task::tasks)
    {
        if (task == nullptr)
        {
            continue; // shouldn't be possible
        }
        if (task->state == "Pending")
        {
            messages::factoryDefaultResetActionConflict(
                asyncResp->res, "FactoryDefaultReset", "FirmwareUpdate");
            return;
        }
    }
    crow::connections::systemBus->async_method_call(
        [asyncResp](const boost::system::error_code& ec) {
            if (ec)
            {
                BMCWEB_LOG_DEBUG("Failed to ResetToDefaults: {}", ec);
                messages::internalError(asyncResp->res);
                return;
            }
            // Factory Reset doesn't actually happen until a reboot
            // Can't erase what the BMC is running on
            doBMCGracefulRestart(asyncResp);
        },
        "xyz.openbmc_project.Software.BMC.Updater",
        "/xyz/openbmc_project/software",
        "xyz.openbmc_project.Common.FactoryReset", "Reset");
}

/**
 * ManagerResetActionInfo derived class for delivering Manager
 * ResetType AllowableValues using ResetInfo schema.
 */
inline void handleManagerResetActionInfo(
    crow::App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& managerId)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }

    if (managerId != BMCWEB_REDFISH_MANAGER_URI_NAME)
    {
        messages::resourceNotFound(asyncResp->res, "Manager", managerId);
        return;
    }

    asyncResp->res.jsonValue["@odata.type"] =
        json_util::odataType("ActionInfo");
    asyncResp->res.jsonValue["@odata.id"] =
        boost::urls::format("/redfish/v1/Managers/{}/ResetActionInfo",
                            BMCWEB_REDFISH_MANAGER_URI_NAME);
    asyncResp->res.jsonValue["Name"] = "Reset Action Info";
    asyncResp->res.jsonValue["Id"] = "ResetActionInfo";
    asyncResp->res.jsonValue["Description"] = "Reset Action Info";
    nlohmann::json::object_t parameter;
    parameter["Name"] = "ResetType";
    parameter["Required"] = true;
    parameter["DataType"] = action_info::ParameterTypes::String;

    nlohmann::json::array_t allowableValues;
    allowableValues.emplace_back("GracefulRestart");
    allowableValues.emplace_back("ForceRestart");
    parameter["AllowableValues"] = std::move(allowableValues);

    nlohmann::json::array_t parameters;
    parameters.emplace_back(std::move(parameter));

    asyncResp->res.jsonValue["Parameters"] = std::move(parameters);
}

/**
 * ManagerResetAction class supports the POST method for the Reset (reboot)
 * action.
 */
inline void requestRoutesManagerResetAction(App& app)
{
    /**
     * Function handles POST method request.
     * Analyzes POST body before sending Reset (Reboot) request data to
     * D-Bus. OpenBMC supports ResetType "GracefulRestart" and
     * "ForceRestart".
     */

    BMCWEB_ROUTE(app, "/redfish/v1/Managers/<str>/Actions/Manager.Reset/")
        .privileges(redfish::privileges::postManager)
        .methods(boost::beast::http::verb::post)(
            std::bind_front(handleManagerResetAction, std::ref(app)));

    BMCWEB_ROUTE(app,
                 "/redfish/v1/Managers/<str>/Actions/Manager.ResetToDefaults/")
        .privileges(redfish::privileges::postManager)
        .methods(boost::beast::http::verb::post)(
            std::bind_front(handleManagerResetToDefaultsAction, std::ref(app)));

    BMCWEB_ROUTE(app, "/redfish/v1/Managers/<str>/ResetActionInfo/")
        .privileges(redfish::privileges::getActionInfo)
        .methods(boost::beast::http::verb::get)(
            std::bind_front(handleManagerResetActionInfo, std::ref(app)));

    BMCWEB_ROUTE(app, "/redfish/v1/Managers/<str>/ResetToDefaultsActionInfo/")
        .privileges(redfish::privileges::getActionInfo)
        .methods(
            boost::beast::http::verb::
                get)([&app](const crow::Request& req,
                            const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                            const std::string& managerId) {
            if (!redfish::setUpRedfishRoute(app, req, asyncResp))
            {
                return;
            }

            if (managerId != BMCWEB_REDFISH_MANAGER_URI_NAME)
            {
                messages::resourceNotFound(asyncResp->res, "Manager",
                                           managerId);
                return;
            }

            asyncResp->res.jsonValue["@odata.type"] =
                json_util::odataType("ActionInfo");
            asyncResp->res.jsonValue["@odata.id"] = boost::urls::format(
                "/redfish/v1/Managers/{}/ResetToDefaultsActionInfo",
                BMCWEB_REDFISH_MANAGER_URI_NAME);
            asyncResp->res.jsonValue["Name"] = "ResetToDefaults Action Info";
            asyncResp->res.jsonValue["Id"] = "ResetToDefaultsActionInfo";
            asyncResp->res.jsonValue["Description"] =
                "The `ActionInfo` schema defines the supported parameters and other "
                "information for a Redfish action.  Supported parameters can "
                "differ among vendors and even among resource instances.  "
                "This data can ensure that action requests from applications "
                "contain supported parameters.";
            nlohmann::json::object_t parameter;
            parameter["Name"] = "ResetType";
            parameter["Required"] = true;
            parameter["DataType"] = action_info::ParameterTypes::String;

            nlohmann::json::array_t allowableValues;
            allowableValues.emplace_back("ResetAll");
            parameter["AllowableValues"] = std::move(allowableValues);

            nlohmann::json::array_t parameters;
            parameters.emplace_back(std::move(parameter));

            asyncResp->res.jsonValue["Parameters"] = std::move(parameters);
        });
}

static constexpr const char* sshConsoleConfigurationIface =
    "xyz.openbmc_project.Configuration.SSHConsoleService";
static constexpr const char* obmcConsoleLogFilePrefix = "obmc-console";
static constexpr const char* obmcConsoleLogFileRotatedSuffix = ".1";
/**
 * @brief Retrieves BMC manager location data over DBus
 *
 * @param[in] asyncResp Shared pointer for completing asynchronous calls
 * @param[in] connectionName - service name
 * @param[in] path - object path
 * @return none
 */
inline void getLocation(const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                        const std::string& connectionName,
                        const std::string& path)
{
    BMCWEB_LOG_DEBUG("Get BMC manager Location data.");

    dbus::utility::getProperty<std::string>(
        connectionName, path,
        "xyz.openbmc_project.Inventory.Decorator.LocationCode", "LocationCode",
        [asyncResp](const boost::system::error_code& ec,
                    const std::string& property) {
            if (ec)
            {
                BMCWEB_LOG_DEBUG("DBUS response error for "
                                 "Location");
                messages::internalError(asyncResp->res);
                return;
            }

            asyncResp->res
                .jsonValue["Location"]["PartLocation"]["ServiceLabel"] =
                property;
        });
}

inline void getCurrentDateTimeValue(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& timeZoneName)
{
    BMCWEB_LOG_DEBUG("Getting Manager Date Time");
    dbus::utility::getProperty<uint64_t>(
        "org.freedesktop.timedate1", "/org/freedesktop/timedate1",
        "org.freedesktop.timedate1", "TimeUSec",
        [asyncResp, timeZoneName](const boost::system::error_code& ec,
                                  const uint64_t& timeUSec) {
            if (ec)
            {
                BMCWEB_LOG_DEBUG("D-BUS response error {}", ec);
                return;
            }
            const std::chrono::time_zone* tz =
                std::chrono::locate_zone(timeZoneName);
            auto now = std::chrono::system_clock::now();
            std::chrono::sys_info tzInfo =
                tz->get_info(std::chrono::floor<std::chrono::seconds>(now));
            auto offset = tzInfo.offset;

            int64_t offsetSecs = offset.count();
            int64_t epochTimeSigned =
                static_cast<int64_t>(timeUSec / 1000000) + offsetSecs;
            std::time_t time = static_cast<std::time_t>(epochTimeSigned);
            std::tm gmTime = *std::gmtime(&time);

            // Format offset as +HH:MM or -HH:MM
            char sign = (offsetSecs >= 0) ? '+' : '-';
            int64_t absOffsetSecs =
                (offsetSecs >= 0) ? offsetSecs : -offsetSecs;
            int offsetHours = static_cast<int>(absOffsetSecs / 3600);
            int offsetMins = static_cast<int>((absOffsetSecs % 3600) / 60);

            std::ostringstream oss;
            oss << std::put_time(&gmTime, "%Y-%m-%dT%H:%M:%S");
            oss << sign << std::setfill('0') << std::setw(2) << offsetHours
                << ":" << std::setfill('0') << std::setw(2) << offsetMins;
            asyncResp->res.jsonValue["DateTime"] = oss.str();
        });
}

// avoid name collision systems.hpp
inline void managerGetLastResetTime(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    BMCWEB_LOG_DEBUG("Getting Manager Last Reset Time");

    dbus::utility::getProperty<uint64_t>(
        "xyz.openbmc_project.State.BMC", "/xyz/openbmc_project/state/bmc0",
        "xyz.openbmc_project.State.BMC", "LastRebootTime",
        [asyncResp](const boost::system::error_code& ec,
                    const uint64_t lastResetTime) {
            if (ec)
            {
                BMCWEB_LOG_DEBUG("D-BUS response error {}", ec);
                return;
            }

            // LastRebootTime is epoch time, in milliseconds
            // https://github.com/openbmc/phosphor-dbus-interfaces/blob/7f9a128eb9296e926422ddc312c148b625890bb6/xyz/openbmc_project/State/BMC.interface.yaml#L19
            uint64_t lastResetTimeStamp = lastResetTime / 1000;

            // Convert to ISO 8601 standard
            asyncResp->res.jsonValue["LastResetTime"] =
                redfish::time_utils::getDateTimeUint(lastResetTimeStamp);
        });
}

/**
 * @brief Set the running firmware image
 *
 * @param[i,o] asyncResp - Async response object
 * @param[i] runningFirmwareTarget - Image to make the running image
 *
 * @return void
 */
inline void setActiveFirmwareImage(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& runningFirmwareTarget)
{
    // Get the Id from /redfish/v1/UpdateService/FirmwareInventory/<Id>
    std::string::size_type idPos = runningFirmwareTarget.rfind('/');
    if (idPos == std::string::npos)
    {
        messages::propertyValueNotInList(asyncResp->res, runningFirmwareTarget,
                                         "@odata.id");
        BMCWEB_LOG_DEBUG("Can't parse firmware ID!");
        return;
    }
    idPos++;
    if (idPos >= runningFirmwareTarget.size())
    {
        messages::propertyValueNotInList(asyncResp->res, runningFirmwareTarget,
                                         "@odata.id");
        BMCWEB_LOG_DEBUG("Invalid firmware ID.");
        return;
    }
    std::string firmwareId = runningFirmwareTarget.substr(idPos);

    // Make sure the image is valid before setting priority
    sdbusplus::message::object_path objPath("/xyz/openbmc_project/software");
    dbus::utility::getManagedObjects(
        getBMCUpdateServiceName(), objPath,
        [asyncResp, firmwareId, runningFirmwareTarget](
            const boost::system::error_code& ec,
            const dbus::utility::ManagedObjectType& subtree) {
            if (ec)
            {
                BMCWEB_LOG_DEBUG("D-Bus response error getting objects.");
                messages::internalError(asyncResp->res);
                return;
            }

            if (subtree.empty())
            {
                BMCWEB_LOG_DEBUG("Can't find image!");
                messages::internalError(asyncResp->res);
                return;
            }

            bool foundImage = false;
            for (const auto& object : subtree)
            {
                const std::string& path =
                    static_cast<const std::string&>(object.first);
                std::size_t idPos2 = path.rfind('/');

                if (idPos2 == std::string::npos)
                {
                    continue;
                }

                idPos2++;
                if (idPos2 >= path.size())
                {
                    continue;
                }

                if (path.substr(idPos2) == firmwareId)
                {
                    foundImage = true;
                    break;
                }
            }

            if (!foundImage)
            {
                messages::propertyValueNotInList(
                    asyncResp->res, runningFirmwareTarget, "@odata.id");
                BMCWEB_LOG_DEBUG("Invalid firmware ID.");
                return;
            }

            BMCWEB_LOG_DEBUG("Setting firmware version {} to priority 0.",
                             firmwareId);

            // Only support Immediate
            // An addition could be a Redfish Setting like
            // ActiveSoftwareImageApplyTime and support OnReset
            sdbusplus::asio::setProperty(
                *crow::connections::systemBus, getBMCUpdateServiceName(),
                "/xyz/openbmc_project/software/" + firmwareId,
                "xyz.openbmc_project.Software.RedundancyPriority", "Priority",
                static_cast<uint8_t>(0),
                [asyncResp](const boost::system::error_code& ec2) {
                    if (ec2)
                    {
                        BMCWEB_LOG_DEBUG("D-Bus response error setting.");
                        messages::internalError(asyncResp->res);
                        return;
                    }
                    doBMCGracefulRestart(asyncResp);
                });
        });
}

inline void afterSetDateTime(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const boost::system::error_code& ec, const sdbusplus::message_t& msg)
{
    if (ec)
    {
        BMCWEB_LOG_DEBUG("Failed to set elapsed time. DBUS response error {}",
                         ec);
        const sd_bus_error* dbusError = msg.get_error();
        if (dbusError != nullptr)
        {
            std::string_view errorName(dbusError->name);
            if (errorName ==
                "org.freedesktop.timedate1.AutomaticTimeSyncEnabled")
            {
                BMCWEB_LOG_DEBUG("Setting conflict");
                messages::propertyValueConflict(
                    asyncResp->res, "DateTime",
                    "Managers/NetworkProtocol/NTPProcotolEnabled");
                return;
            }
        }
        messages::internalError(asyncResp->res);
        return;
    }
    asyncResp->res.result(boost::beast::http::status::no_content);
}

inline void setTimeZoneName(const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                            const std::string& timeZoneName)
{
    BMCWEB_LOG_DEBUG("Set Time Zone Name: {}", timeZoneName);

    // Validate timezone before attempting to set it
    try
    {
        const std::chrono::time_zone* tz =
            std::chrono::locate_zone(timeZoneName);
        if (tz == nullptr)
        {
            BMCWEB_LOG_ERROR("Invalid timezone: {}", timeZoneName);
            messages::propertyValueFormatError(asyncResp->res, timeZoneName,
                                               "TimeZoneName");
            return;
        }
    }
    catch (const std::runtime_error& e)
    {
        BMCWEB_LOG_ERROR("Invalid timezone: {}, error: {}", timeZoneName,
                         e.what());
        messages::propertyValueFormatError(asyncResp->res, timeZoneName,
                                           "TimeZoneName");
        return;
    }

    crow::utility::saveTimeZone(crow::utility::localTimeZone, timeZoneName);

    crow::connections::systemBus->async_method_call(
        [asyncResp](const boost::system::error_code& ec,
                    const sdbusplus::message_t& msg) {
            afterSetDateTime(asyncResp, ec, msg);
        },
        "org.freedesktop.timedate1", "/org/freedesktop/timedate1",
        "org.freedesktop.timedate1", "SetTimezone", timeZoneName, true);
}

inline void setDateTime(const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                        const std::string& datetime)
{
    BMCWEB_LOG_DEBUG("Set date time: {}", datetime);

    std::optional<redfish::time_utils::usSinceEpoch> us =
        redfish::time_utils::dateStringToEpoch(datetime);
    if (!us)
    {
        messages::propertyValueFormatError(asyncResp->res, datetime,
                                           "DateTime");
        return;
    }
    dbus::utility::getProperty<std::string>(
        "org.freedesktop.timedate1", "/org/freedesktop/timedate1",
        "org.freedesktop.timedate1", "Timezone",
        [asyncResp,
         us](const boost::system::error_code& ec, const std::string& timezone) {
            if (ec)
            {
                BMCWEB_LOG_DEBUG("DBUS response error for "
                                 "TimeZoneName");
                messages::internalError(asyncResp->res);
                return;
            }
            // Set timezone
            setenv("TZ", timezone.c_str(), 1);
            tzset();

            // Get current time
            time_t now = time(nullptr);
            struct tm localTm;
            localtime_r(&now, &localTm);

            long int offset_sec = localTm.tm_gmtoff;
            int64_t offset_microseconds =
                static_cast<int64_t>(offset_sec) * 1000000;

            int64_t adjustedEpochTime = us->count() - (offset_microseconds);

            // Set the absolute datetime
            bool relative = false;
            bool interactive = false;
            crow::connections::systemBus->async_method_call(
                [asyncResp](const boost::system::error_code& ec1,
                            const sdbusplus::message_t& msg) {
                    afterSetDateTime(asyncResp, ec1, msg);
                },
                "org.freedesktop.timedate1", "/org/freedesktop/timedate1",
                "org.freedesktop.timedate1", "SetTime", adjustedEpochTime,
                relative, interactive);
        });
}

inline void checkForQuiesced(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    dbus::utility::getProperty<std::string>(
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1/unit/obmc-bmc-service-quiesce@0.target",
        "org.freedesktop.systemd1.Unit", "ActiveState",
        [asyncResp](const boost::system::error_code& ec,
                    const std::string& val) {
            if (!ec)
            {
                if (val == "active")
                {
                    asyncResp->res.jsonValue["Status"]["Health"] =
                        resource::Health::Critical;
                    asyncResp->res.jsonValue["Status"]["State"] =
                        resource::State::Quiesced;
                    return;
                }
            }
            asyncResp->res.jsonValue["Status"]["Health"] = resource::Health::OK;
            asyncResp->res.jsonValue["Status"]["State"] =
                resource::State::Enabled;
        });
}

inline void getPhysicalAssets(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const boost::system::error_code& ec,
    const dbus::utility::DBusPropertiesMap& propertiesList)
{
    if (ec)
    {
        BMCWEB_LOG_DEBUG("Can't get bmc asset!");
        return;
    }

    const std::string* partNumber = nullptr;
    const std::string* serialNumber = nullptr;
    const std::string* manufacturer = nullptr;
    const std::string* model = nullptr;
    const std::string* sparePartNumber = nullptr;

    const bool success = sdbusplus::unpackPropertiesNoThrow(
        dbus_utils::UnpackErrorPrinter(), propertiesList, "PartNumber",
        partNumber, "SerialNumber", serialNumber, "Manufacturer", manufacturer,
        "Model", model, "SparePartNumber", sparePartNumber);

    if (!success)
    {
        messages::internalError(asyncResp->res);
        return;
    }

    if (partNumber != nullptr)
    {
        asyncResp->res.jsonValue["PartNumber"] = *partNumber;
    }

    if (serialNumber != nullptr)
    {
        asyncResp->res.jsonValue["SerialNumber"] = *serialNumber;
    }

    if (manufacturer != nullptr)
    {
        asyncResp->res.jsonValue["Manufacturer"] = *manufacturer;
    }

    if (model != nullptr)
    {
        asyncResp->res.jsonValue["Model"] = *model;
    }

    if (sparePartNumber != nullptr)
    {
        asyncResp->res.jsonValue["SparePartNumber"] = *sparePartNumber;
    }
}

inline void getManagerData(const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                           const boost::system::error_code& ec,
                           const std::string& managerPath,
                           const dbus::utility::MapperServiceMap& serviceMap)

{
    if (ec)
    {
        BMCWEB_LOG_DEBUG("D-Bus response error on GetSubTree {}", ec);
        return;
    }
    if (managerPath.empty() || serviceMap.empty())
    {
        BMCWEB_LOG_DEBUG("Can't find bmc D-Bus object!");
        return;
    }

    for (const auto& [connectionName, interfaces] : serviceMap)
    {
        for (const auto& interfaceName : interfaces)
        {
            if (interfaceName ==
                "xyz.openbmc_project.Inventory.Decorator.Asset")
            {
                dbus::utility::getAllProperties(
                    *crow::connections::systemBus, connectionName, managerPath,
                    "xyz.openbmc_project.Inventory.Decorator.Asset",
                    std::bind_front(getPhysicalAssets, asyncResp));
            }
            else if (interfaceName ==
                     "xyz.openbmc_project.Inventory.Decorator.LocationCode")
            {
                getLocation(asyncResp, connectionName, managerPath);
            }
        }
    }
}

inline void handleManagerGet(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& managerId)
{
    asyncResp->res.clearHeader(boost::beast::http::field::allow);

    std::string uuid = persistent_data::getConfig().systemUuid;
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    if (!membersResponseGet(asyncResp, managerId, "ManagerCollection"))
    {
        return;
    }
    if (managerId != BMCWEB_REDFISH_MANAGER_URI_NAME)
    {
        messages::resourceNotFound(asyncResp->res, "Manager", managerId);
        return;
    }
    asyncResp->res.addHeader("Allow", "GET, PATCH");
    ishandleManagersInstanceGet = true;

    asyncResp->res.jsonValue["@odata.id"] =
        boost::urls::format("/redfish/v1/Managers/{}", managerId);
    asyncResp->res.jsonValue["@odata.type"] = json_util::odataType("Manager");
    asyncResp->res.jsonValue["Id"] = managerId;
    asyncResp->res.jsonValue["Name"] = "OpenBmc Manager";
    asyncResp->res.jsonValue["Description"] = "Baseboard Management Controller";
    asyncResp->res.jsonValue["PowerState"] = resource::PowerState::On;

    asyncResp->res.jsonValue["ManagerType"] = manager::ManagerType::BMC;
    asyncResp->res.jsonValue["UUID"] = systemd_utils::getUuid();
    asyncResp->res.jsonValue["ServiceEntryPointUUID"] = uuid;
    asyncResp->res.jsonValue["Model"] = "OpenBmc"; // TODO(ed), get model

    asyncResp->res.jsonValue["LogServices"]["@odata.id"] =
        boost::urls::format("/redfish/v1/Managers/{}/LogServices", managerId);
    asyncResp->res.jsonValue["NetworkProtocol"]["@odata.id"] =
        boost::urls::format("/redfish/v1/Managers/{}/NetworkProtocol",
                            managerId);
#if (!defined(ONETREE_RM)) && (!defined(ONETREE_PSM))
    asyncResp->res.jsonValue["SerialInterfaces"]["@odata.id"] =
        boost::urls::format("/redfish/v1/Managers/{}/SerialInterfaces",
                            BMCWEB_REDFISH_MANAGER_URI_NAME);
#endif
    asyncResp->res.jsonValue["EthernetInterfaces"]["@odata.id"] =
        boost::urls::format("/redfish/v1/Managers/{}/EthernetInterfaces",
                            managerId);

    manager_utils::getServiceIdentification(asyncResp, false);

#if (!defined(ONETREE_RM))
    // default oem data
    nlohmann::json& oem = asyncResp->res.jsonValue["Oem"];
#ifdef ONETREE_INTELSIPACK
    nlohmann::json& oemIntel = oem["Intel"];
    oemIntel["@odata.type"] = json_util::odataType("IntelManager", "Intel");
    oemIntel["@odata.id"] = boost::urls::format(
        "/redfish/v1/Managers/{}#/Oem/Intel", BMCWEB_REDFISH_MANAGER_URI_NAME);
    oemIntel["NodeManager"] = {
        {"@odata.id",
         boost::urls::format("/redfish/v1/Managers/{}/Oem/Intel/NodeManager",
                             BMCWEB_REDFISH_MANAGER_URI_NAME)}};
#endif
    oem["@odata.id"] = boost::urls::format("/redfish/v1/Managers/{}#/Oem",
                                           BMCWEB_REDFISH_MANAGER_URI_NAME);
#endif
    // Manager.Reset (an action) can be many values, OpenBMC only
    // supports BMC reboot.
    nlohmann::json& managerReset =
        asyncResp->res.jsonValue["Actions"]["#Manager.Reset"];
    managerReset["target"] = boost::urls::format(
        "/redfish/v1/Managers/{}/Actions/Manager.Reset", managerId);
    managerReset["@Redfish.ActionInfo"] = boost::urls::format(
        "/redfish/v1/Managers/{}/ResetActionInfo", managerId);

    // ResetToDefaults (Factory Reset) has values like
    // PreserveNetworkAndUsers and PreserveNetwork that aren't supported
    // on OpenBMC
#if (!defined(ONETREE_RM)) && (!defined(ONETREE_PSM))
    nlohmann::json& resetToDefaults =
        asyncResp->res.jsonValue["Actions"]["#Manager.ResetToDefaults"];
    resetToDefaults["target"] = boost::urls::format(
        "/redfish/v1/Managers/{}/Actions/Manager.ResetToDefaults", managerId);
    resetToDefaults["ResetType@Redfish.AllowableValues"] =
        nlohmann::json::array_t({"ResetAll"});
    resetToDefaults["@Redfish.ActionInfo"] =
        boost::urls::format("/redfish/v1/Managers/{}/ResetToDefaultsActionInfo",
                            managerId);
#endif

#ifndef ONETREE_PSM

    dbus::utility::getProperty<std::string>(
        "org.freedesktop.timedate1", "/org/freedesktop/timedate1",
        "org.freedesktop.timedate1", "Timezone",
        [asyncResp](const boost::system::error_code& ec,
                    const std::string& property) {
            if (ec)
            {
                BMCWEB_LOG_DEBUG("DBUS response error for "
                                 "TimeZoneName");
                messages::internalError(asyncResp->res);
                return;
            }

            asyncResp->res.jsonValue["TimeZoneName"] = property;
            getCurrentDateTimeValue(asyncResp, property);
        });
#endif
    // TODO (Gunnar): Remove these one day since moved to ComputerSystem
    // Still used by OCP profiles
    // https://github.com/opencomputeproject/OCP-Profiles/issues/23
    // Fill in CommandShell info

    asyncResp->res.jsonValue["CommandShell"]["ServiceEnabled"] = true;
    asyncResp->res.jsonValue["CommandShell"]["MaxConcurrentSessions"] = 1;
    asyncResp->res.jsonValue["CommandShell"]["ConnectTypesSupported"] = {
        "SSH", "IPMI"};
#if !defined(ONETREE_PSM) &&                                                   \
    !BMCWEB_EXPERIMENTAL_REDFISH_MULTI_COMPUTER_SYSTEM && !defined(ONETREE_RM)
    {
        asyncResp->res.jsonValue["Links"]["ManagerForServers@odata.count"] = 1;

        nlohmann::json::array_t managerForServers;
        nlohmann::json::object_t manager;
        manager["@odata.id"] = boost::urls::format(
            "/redfish/v1/Systems/{}", BMCWEB_REDFISH_SYSTEM_URI_NAME);
        managerForServers.emplace_back(std::move(manager));

        asyncResp->res.jsonValue["Links"]["ManagerForServers"] =
            std::move(managerForServers);
    }
#endif

#if (!defined(ONETREE_RM)) && (!defined(ONETREE_PSM))
    sw_util::populateSoftwareInformation(asyncResp, sw_util::bmcPurpose,
                                         "FirmwareVersion", true);
#endif
    managerGetLastResetTime(asyncResp);
    getSystemLocationIndicatorActive(asyncResp);
#if (!defined(ONETREE_RM)) && (!defined(ONETREE_PSM))
    // ManagerDiagnosticData is added for all BMCs.
    nlohmann::json& managerDiagnosticData =
        asyncResp->res.jsonValue["ManagerDiagnosticData"];
    managerDiagnosticData["@odata.id"] = boost::urls::format(
        "/redfish/v1/Managers/{}/ManagerDiagnosticData", managerId);

    getMainChassisId(
        asyncResp, [](const std::string& chassisId,
                      const std::shared_ptr<bmcweb::AsyncResp>& aRsp) {
            aRsp->res.jsonValue["Links"]["ManagerForChassis@odata.count"] = 1;
            nlohmann::json::array_t managerForChassis;
            nlohmann::json::object_t managerObj;
            boost::urls::url chassiUrl =
                boost::urls::format("/redfish/v1/Chassis/{}", chassisId);
            managerObj["@odata.id"] = chassiUrl;
            managerForChassis.emplace_back(std::move(managerObj));
            aRsp->res.jsonValue["Links"]["ManagerForChassis"] =
                std::move(managerForChassis);
            aRsp->res.jsonValue["Links"]["ManagerInChassis"]["@odata.id"] =
                chassiUrl;
        });
#endif
    dbus::utility::getProperty<double>(
        "org.freedesktop.systemd1", "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager", "Progress",
        [asyncResp](const boost::system::error_code& ec, double val) {
            if (ec)
            {
                BMCWEB_LOG_ERROR("Error while getting progress");
                messages::internalError(asyncResp->res);
                return;
            }
            if (val < 1.0)
            {
                asyncResp->res.jsonValue["Status"]["Health"] =
                    resource::Health::OK;
                asyncResp->res.jsonValue["Status"]["State"] =
                    resource::State::Starting;
                return;
            }
            checkForQuiesced(asyncResp);
        });
    manager_utils::getValidManagerPath(
        asyncResp, managerId, std::bind_front(getManagerData, asyncResp));
    etag_utils::setEtagOmitDateTimeHandler(asyncResp);

    RedfishService::getInstance(app).handleSubRoute(req, asyncResp);
}
inline void handleManagerPatch(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& managerId)
{
    asyncResp->res.clearHeader(boost::beast::http::field::allow);
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    if (!membersResponseGet(asyncResp, managerId, "ManagerCollection"))
    {
        return;
    }
    asyncResp->res.addHeader(
        boost::beast::http::field::link,
        "</redfish/v1/JsonSchemas/Manager/Manager.json>; rel=describedby");
    if (managerId != BMCWEB_REDFISH_MANAGER_URI_NAME)
    {
        messages::resourceNotFound(asyncResp->res, "Manager", managerId);
        return;
    }
    std::optional<std::string> activeSoftwareImageOdataId;
    std::optional<std::string> datetime;
    std::optional<std::string> timeZoneName;
    std::optional<bool> locationIndicatorActive;
    std::optional<std::string> vId;
    std::optional<nlohmann::json::object_t> pidControllers;
    std::optional<nlohmann::json::object_t> fanControllers;
    std::optional<nlohmann::json::object_t> fanZones;
    std::optional<nlohmann::json::object_t> stepwiseControllers;
    std::optional<std::string> profile;
    std::optional<std::string> serviceIdentification;
    // clang-format off
        if (!json_util::readJsonPatch(//
        req, asyncResp->res, //
              "DateTime", datetime, //
              "Links/ActiveSoftwareImage/@odata.id", activeSoftwareImageOdataId, //
             /* "Oem/OpenBmc/Fan/FanControllers", fanControllers, //
              "Oem/OpenBmc/Fan/FanZones", fanZones, //
              "Oem/OpenBmc/Fan/PidControllers", pidControllers, //
              "Oem/OpenBmc/Fan/Profile", profile, //
              "Oem/OpenBmc/Fan/StepwiseControllers", stepwiseControllers, // */
              "Id", vId, //
              "TimeZoneName", timeZoneName, //
              "LocationIndicatorActive", locationIndicatorActive, //
              "ServiceIdentification", serviceIdentification    //
        ))
        {
            return;
        }
    // clang-format on
    if (vId)
    {
        messages::propertyNotWritable(asyncResp->res, "Id");
        asyncResp->res.result(boost::beast::http::status::bad_request);
        return;
    }
    if (activeSoftwareImageOdataId)
    {
        setActiveFirmwareImage(asyncResp, *activeSoftwareImageOdataId);
    }
    if (timeZoneName.has_value())
    {
        setTimeZoneName(asyncResp, *timeZoneName);
    }
    if (datetime)
    {
        setDateTime(asyncResp, *datetime);
    }
    if (locationIndicatorActive)
    {
        setSystemLocationIndicatorActive(asyncResp, *locationIndicatorActive);
    }
    if (serviceIdentification)
    {
        manager_utils::setServiceIdentification(asyncResp,
                                                serviceIdentification.value());
    }
    // We are not using the controllers and profile. So, commenting the
    // SubRout call.
    // RedfishService::getInstance(app).handleSubRoute(req, asyncResp);
}

inline void handleManagerCollectionGet(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    // Collections don't include the static data added by SubRoute
    // because it has a duplicate entry for members
    asyncResp->res.jsonValue["@odata.id"] = "/redfish/v1/Managers";
    asyncResp->res.jsonValue["@odata.type"] =
        "#ManagerCollection.ManagerCollection";
    asyncResp->res.jsonValue["Name"] = "Manager Collection";
    asyncResp->res.jsonValue["Description"] = "The collection for Managers";
    asyncResp->res.jsonValue["Members@odata.count"] = 1;
    nlohmann::json::array_t members;
    nlohmann::json& bmc = members.emplace_back();
    bmc["@odata.id"] = boost::urls::format("/redfish/v1/Managers/{}",
                                           BMCWEB_REDFISH_MANAGER_URI_NAME);
    asyncResp->res.jsonValue["Members"] = std::move(members);
}

inline void requestRoutesManager(App& app)
{
    BMCWEB_ROUTE(app, "/redfish/v1/Managers/<str>/")
        .privileges(redfish::privileges::getManager)
        .methods(boost::beast::http::verb::get)(
            std::bind_front(handleManagerGet, std::ref(app)));

    BMCWEB_ROUTE(app, "/redfish/v1/Managers/<str>/")
        .privileges(redfish::privileges::patchManager)
        .methods(boost::beast::http::verb::patch)(
            std::bind_front(handleManagerPatch, std::ref(app)));

    BMCWEB_ROUTE(app, "/redfish/v1/Managers/<str>/")
        .privileges(redfish::privileges::getManager)
        .methods(boost::beast::http::verb::post,
                 boost::beast::http::verb::delete_)(
            [&app](const crow::Request& req,
                   const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                   const std::string& managerId) {
                asyncResp->res.clearHeader(boost::beast::http::field::allow);
                if (!redfish::setUpRedfishRoute(app, req, asyncResp))
                {
                    return;
                }
                if (!membersResponseGet(asyncResp, managerId,
                                        "ManagerCollection"))
                {
                    return;
                }
                if (managerId != BMCWEB_REDFISH_MANAGER_URI_NAME)
                {
                    messages::resourceNotFound(asyncResp->res, "Manager",
                                               managerId);
                    return;
                }
                asyncResp->res.addHeader("Allow", "GET, PATCH");
                messages::operationNotAllowed(asyncResp->res);
                return;
            });

    BMCWEB_ROUTE(app, "/redfish/v1/Managers/")
        .privileges(redfish::privileges::getManagerCollection)
        .methods(boost::beast::http::verb::get)(
            std::bind_front(handleManagerCollectionGet, std::ref(app)));
}

// Add function declarations for functions used before they're defined:
static inline void findSerialDevice(std::vector<std::string>& tokens);
static inline void getSerialServiceState(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& SerialName);

// Add these function declarations near the top of the namespace:
inline FILE* safe_popen(const char* command, const char* type)
{
    return popen(command, type);
}

inline int safe_system(const char* command)
{
    return system(command);
}

// Check if a serial device exists
inline bool isSerialDeviceExists(const std::string& serialName)
{
    std::string devicePath = "/dev/" + serialName;
    bool deviceExists = std::filesystem::exists(devicePath) &&
                        std::filesystem::is_character_file(devicePath);
    return deviceExists;
}

void SttyValueCmd(const string& cmd, string item, string& value)
{
    char buffer[512];
    size_t found, found_end;
    FILE* pipe = safe_popen(cmd.c_str(), "r");
    if (!pipe)
    {
        return;
    }
    while (!feof(pipe))
    {
        if (fgets(buffer, sizeof(buffer), pipe) != NULL)
        {
            if ((found = string(buffer).find(item)) != std::string::npos)
            {
                found_end =
                    string(buffer).substr(found + item.size()).find(" ");
                value = string(buffer).substr(found + item.size(), found_end);
            }
        }
    }
    pclose(pipe);
}

void SttyStatusCmd(const string& cmd, string item, bool& result)
{
    char buffer[512];
    FILE* pipe = safe_popen(cmd.c_str(), "r");
    if (!pipe)
    {
        result = false;
        return;
    }
    result = false; // Initialize to false
    while (!feof(pipe))
    {
        if (fgets(buffer, sizeof(buffer), pipe) != NULL)
        {
            std::string line(buffer);
            // Look for the item in the line
            size_t found = line.find(item);
            if (found != std::string::npos)
            {
                // Check if the item is negated (preceded by -)
                if (found > 0 && line[found - 1] == '-')
                {
                    result = false; // Item is disabled
                }
                else
                {
                    result = true; // Item is enabled
                }
                break;             // Found the item, stop searching
            }
        }
    }
    pclose(pipe);
}

inline void handleManagerSerialInterfaceGet(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& serialName)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }

    const bool isIpmiSol = (serialName == "IPMI-SOL");
    const bool isIpmiSol1 = (serialName == "IPMI-SOL1");
    const bool dualHost = system_utils::isDualHostEnabled();

    auto setCommonSerialInterfaceFields = [asyncResp, serialName]() {
        asyncResp->res.addHeader("Allow", "GET, PATCH");
        asyncResp->res.jsonValue["@odata.id"] =
            boost::urls::format("/redfish/v1/Managers/{}/SerialInterfaces/{}",
                                BMCWEB_REDFISH_MANAGER_URI_NAME, serialName);
        asyncResp->res.jsonValue["@odata.type"] =
            json_util::odataType("SerialInterface");
        asyncResp->res.jsonValue["Name"] = "Manager Serial Interface";
        asyncResp->res.jsonValue["Description"] =
            "Management for Serial Interface";
        asyncResp->res.jsonValue["Id"] = serialName;
    };

    if (isIpmiSol || (dualHost && isIpmiSol1))
    {
#ifdef ONETREE_EVB_NUVOTON_NPCM845
        messages::resourceNotFound(asyncResp->res, "SerialInterface",
                                   serialName);
        return;
#else
        std::string serialInterfaceService =
            isIpmiSol ? consoleDbusService : console1DbusService;
        std::string serialInterfaceObject =
            isIpmiSol ? consoleDbusObject : console1DbusObject;

        auto populateIpmiSolResponse = [asyncResp, serialName,
                                        serialInterfaceService,
                                        serialInterfaceObject,
                                        setCommonSerialInterfaceFields]() {
            dbus::utility::getProperty<uint64_t>(
                serialInterfaceService, serialInterfaceObject,
                consoleDbusInterface, "Baud",
                [asyncResp, serialName, setCommonSerialInterfaceFields](
                    const boost::system::error_code& ec, uint64_t val) {
                    if (ec)
                    {
                        BMCWEB_LOG_ERROR(
                            "D-Bus error getting Baud rate for SerialInterface {}: {}",
                            serialName, ec);
                        messages::internalError(asyncResp->res);
                        return;
                    }
                    setCommonSerialInterfaceFields();
                    asyncResp->res.jsonValue["BitRate"] = std::to_string(val);
                });
        };

        if (dualHost)
        {
            service_util::resolveConsoleServiceName(
                asyncResp, serialName,
                [asyncResp, serialName, populateIpmiSolResponse](
                    const std::string& consoleMgrService) {
                    if (consoleMgrService.empty())
                    {
                        return;
                    }
                    service_util::getMaskedStatus(
                        asyncResp, consoleMgrService, "SerialInterface",
                        "Masked",
                        [asyncResp, serialName,
                         populateIpmiSolResponse](bool isMasked) {
                            if (asyncResp->res.result() !=
                                boost::beast::http::status::ok)
                            {
                                BMCWEB_LOG_ERROR(
                                    "getMaskedStatus failed for SerialInterface {}, response already has error",
                                    serialName);
                                return;
                            }
                            if (isMasked)
                            {
                                messages::serviceDisabled(
                                    asyncResp->res,
                                    "/redfish/v1/Managers/" +
                                        std::string(
                                            BMCWEB_REDFISH_MANAGER_URI_NAME) +
                                        "/SerialInterfaces/" + serialName);
                                return;
                            }
                            populateIpmiSolResponse();
                        });
                });
            return;
        }

        std::string consoleMgrService =
            isIpmiSol ? consoleServiceName : console1ServiceName;
        service_util::getMaskedStatus(
            asyncResp, consoleMgrService, "SerialInterface", "Masked",
            [asyncResp, serialName, populateIpmiSolResponse](bool isMasked) {
                if (asyncResp->res.result() != boost::beast::http::status::ok)
                {
                    BMCWEB_LOG_ERROR(
                        "getMaskedStatus failed for SerialInterface {}, response already has error",
                        serialName);
                    return;
                }
                if (isMasked)
                {
                    messages::serviceDisabled(
                        asyncResp->res,
                        "/redfish/v1/Managers/" +
                            std::string(BMCWEB_REDFISH_MANAGER_URI_NAME) +
                            "/SerialInterfaces/" + serialName);
                    return;
                }
                populateIpmiSolResponse();
            });
        return;
#endif
    }

    auto fillSerialResponseCb = [asyncResp, serialName,
                                 setCommonSerialInterfaceFields](
                                    const char* resourceName) {
        std::vector<std::string> tokens;
        bool check = false;
        bool stopBits = false;
        bool hwControl = false;
        bool swControl = false;
        bool parityEnable = false;
        bool parityOdd = false;
        std::string bitRate;
        std::string dataBits;

        findSerialDevice(tokens);
        for (const auto& token : tokens)
        {
            if (serialName != token)
            {
                continue;
            }

            check = true;
            setCommonSerialInterfaceFields();

            std::string sttyCmd = "stty -a -F /dev/" + serialName;
            SttyStatusCmd(sttyCmd, "cstopb", stopBits);
            SttyStatusCmd(sttyCmd, "crtscts", hwControl);
            SttyStatusCmd(sttyCmd, "ixon", swControl);
            SttyStatusCmd(sttyCmd, "parenb", parityEnable);
            SttyStatusCmd(sttyCmd, "parodd", parityOdd);
            SttyValueCmd(sttyCmd, "speed ", bitRate);
            SttyValueCmd(sttyCmd, "cs", dataBits);

            if (!bitRate.empty())
            {
                asyncResp->res.jsonValue["BitRate"] = bitRate;
            }
            if (!dataBits.empty())
            {
                asyncResp->res.jsonValue["DataBits"] = dataBits;
            }

            getSerialServiceState(asyncResp, serialName);
            asyncResp->res.jsonValue["StopBits"] = stopBits ? "2" : "1";

            if (swControl)
            {
                asyncResp->res.jsonValue["FlowControl"] = "Software";
            }
            else if (hwControl)
            {
                asyncResp->res.jsonValue["FlowControl"] = "Hardware";
            }
            else
            {
                asyncResp->res.jsonValue["FlowControl"] = "None";
            }

            if (!parityEnable)
            {
                asyncResp->res.jsonValue["Parity"] = "None";
            }
            else if (parityOdd)
            {
                asyncResp->res.jsonValue["Parity"] = "Odd";
            }
            else
            {
                asyncResp->res.jsonValue["Parity"] = "Even";
            }

            if (resourceName != nullptr && resourceName[0] != '\0')
            {
                std::string name = std::string(resourceName);
                std::filesystem::path logDir = "/var/log";
                for (const std::filesystem::directory_entry& dirEnt :
                     std::filesystem::directory_iterator(logDir))
                {
                    std::string filename = dirEnt.path().filename();
                    if (!boost::starts_with(filename,
                                            obmcConsoleLogFilePrefix) ||
                        boost::ends_with(filename,
                                         obmcConsoleLogFileRotatedSuffix) ||
                        filename.find(name) == std::string::npos)
                    {
                        continue;
                    }

                    nlohmann::json& console =
                        asyncResp->res.jsonValue["Oem"]["ConsoleLog"];
                    console["@odata.id"] =
                        "/redfish/v1/Managers/bmc/SerialInterfaces/" + name +
                        "/ConsoleLog";
                    console["Name"] = name;

                    std::string rotateFileName =
                        filename + obmcConsoleLogFileRotatedSuffix;
                    std::uintmax_t totalSize = 0;
                    if (std::filesystem::exists(logDir / rotateFileName))
                    {
                        totalSize +=
                            std::filesystem::file_size(logDir / rotateFileName);
                    }
                    if (std::filesystem::exists(logDir / filename))
                    {
                        totalSize +=
                            std::filesystem::file_size(logDir / filename);
                    }
                    else
                    {
                        messages::internalError(asyncResp->res);
                        asyncResp->res.jsonValue["error"]["message"] =
                            "Failed to open " + name + "'s log files";
                        return;
                    }

                    console["OutputSize"] = totalSize;
                    std::filesystem::file_time_type ftime =
                        std::filesystem::last_write_time(logDir / filename);
                    std::time_t cftime = std::chrono::system_clock::to_time_t(
                        std::chrono::file_clock::to_sys(ftime));
                    console["LastUpdated"] =
                        redfish::time_utils::getDateTimeStdtime(cftime);
                    break;
                }
            }

            break;
        }

        if (!check)
        {
            messages::resourceNotFound(asyncResp->res, "SerialInterface",
                                       serialName);
        }
    };

    std::string targetConsoleInterface =
        std::string(sshConsoleConfigurationIface) + "." + serialName;
    crow::connections::systemBus->async_method_call(
        [asyncResp, targetConsoleInterface, fillSerialResponseCb](
            const boost::system::error_code ec,
            const dbus::utility::MapperGetSubTreeResponse& subtree) {
            if (ec)
            {
                messages::internalError(asyncResp->res);
                return;
            }
            if (subtree.empty())
            {
                fillSerialResponseCb("");
                return;
            }
            if (subtree.size() > 1)
            {
                messages::internalError(asyncResp->res);
                return;
            }

            auto objectPath = subtree[0].first;
            crow::connections::systemBus->async_method_call(
                [asyncResp, fillSerialResponseCb](
                    const boost::system::error_code ec2,
                    const std::variant<std::string>& variantName) {
                    if (ec2)
                    {
                        messages::internalError(asyncResp->res);
                        return;
                    }
                    const std::string* foundName =
                        std::get_if<std::string>(&(variantName));
                    if (foundName == nullptr)
                    {
                        messages::internalError(asyncResp->res);
                        return;
                    }
                    fillSerialResponseCb(foundName->c_str());
                },
                "xyz.openbmc_project.EntityManager", objectPath.c_str(),
                "org.freedesktop.DBus.Properties", "Get",
                targetConsoleInterface.c_str(), "Name");
        },
        "xyz.openbmc_project.ObjectMapper",
        "/xyz/openbmc_project/object_mapper",
        "xyz.openbmc_project.ObjectMapper", "GetSubTree", "/", 0,
        std::array<const char*, 1>{targetConsoleInterface.c_str()});
}

inline bool isDeviceEnabled(const std::string& deviceName)
{
    if (!deviceName.starts_with("ttyS"))
    {
        return false;
    }

    std::string devicePath = "/dev/" + deviceName;
    // Open with non-blocking flag to avoid hanging on hardware lines
    int fd = open(devicePath.c_str(), O_RDWR | O_NONBLOCK | O_NOCTTY);
    if (fd < 0)
    {
        return false;
    }

    struct serial_struct serInfo;
    bool isEnabled = false;

    if (ioctl(fd, TIOCGSERIAL, &serInfo) == 0)
    {
        if (serInfo.type != PORT_UNKNOWN)
        {
            isEnabled = true;
        }
    }

    close(fd);
    return isEnabled;
}

static inline void findSerialDevice(std::vector<std::string>& tokens)
{
    // Use the filesystem lib to search for ttyS* at /dev instead of find
    // shellCmd, to resolve the special character checking failure in
    // safe_popen.
    std::filesystem::path devDir = "/dev";
    std::regex pattern("^ttyS[0-9]+$"); // Matches "ttyS*"
    for (const std::filesystem::directory_entry& entry :
         std::filesystem::directory_iterator(devDir))
    {
        if (entry.is_character_file())
        { // Ensures it's a character device
            std::string filename = entry.path().filename().string();
            if (std::regex_match(filename, pattern))
            {
                if (isDeviceEnabled(filename))
                {
                    tokens.push_back(filename.c_str());
                }
            }
        }
    }
    return;
}
static inline void getSerialServiceState(
    const std::shared_ptr<bmcweb::AsyncResp>& aResp, const std::string& token)
{
    std::string serviceName = "obmc-console@" + token + ".service";
    crow::connections::systemBus->async_method_call(
        [aResp](
            const boost::system::error_code ec,
            const std::vector<std::tuple<std::string, uint32_t, std::string>>&
                result) {
            if (ec || result.empty())
            {
                aResp->res.jsonValue["InterfaceEnabled"] = false;
                return;
            }
            aResp->res.jsonValue["InterfaceEnabled"] = true;
        },
        "org.freedesktop.systemd1", "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager", "GetUnitProcesses", serviceName);
}

inline void handleManagerSerialInterfaceCollectionDelete(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& managerId)
{
    asyncResp->res.clearHeader(boost::beast::http::field::allow);
    asyncResp->res.addHeader("Allow", "GET");
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    if (managerId != BMCWEB_REDFISH_MANAGER_URI_NAME)
    {
        messages::resourceNotFound(asyncResp->res, "Manager", managerId);
        return;
    }
    messages::operationNotAllowed(asyncResp->res);
}

inline void handleManagerSerialInterfaceCollectionDeleteSol(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& managerId)
{
    asyncResp->res.clearHeader(boost::beast::http::field::allow);
    asyncResp->res.addHeader("Allow", "GET, PATCH");
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    if (managerId != BMCWEB_REDFISH_MANAGER_URI_NAME)
    {
        messages::resourceNotFound(asyncResp->res, "Manager", managerId);
        return;
    }
    messages::operationNotAllowed(asyncResp->res);
}

inline void requestRoutesManagerSerialInterface(App& app)
{
    BMCWEB_ROUTE(app, "/redfish/v1/Managers/<str>/SerialInterfaces/")
        .privileges(redfish::privileges::getSerialInterfaceCollection)
        .methods(
            boost::beast::http::verb::
                get)([&app](const crow::Request& req,
                            const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                            const std::string& managerId) {
            if (!redfish::setUpRedfishRoute(app, req, asyncResp))
            {
                return;
            }

            if (managerId != BMCWEB_REDFISH_MANAGER_URI_NAME)
            {
                messages::resourceNotFound(asyncResp->res, "Manager",
                                           managerId);
                return;
            }
            asyncResp->res.clearHeader(boost::beast::http::field::allow);
            asyncResp->res.addHeader("Allow", "GET");
            asyncResp->res.jsonValue["@odata.id"] =
                boost::urls::format("/redfish/v1/Managers/{}/SerialInterfaces/",
                                    BMCWEB_REDFISH_MANAGER_URI_NAME);
            asyncResp->res.jsonValue["@odata.type"] =
                "#SerialInterfaceCollection.SerialInterfaceCollection";
            asyncResp->res.jsonValue["Name"] = "Serial Interface Collection";
            asyncResp->res.jsonValue["Description"] =
                "Collection of Serial Interfaces for this System";

            nlohmann::json::array_t members;
#ifndef ONETREE_EVB_NUVOTON_NPCM845
            members.emplace_back(nlohmann::json::object(
                {{"@odata.id",
                  boost::urls::format(
                      "/redfish/v1/Managers/{}/SerialInterfaces/IPMI-SOL",
                      BMCWEB_REDFISH_MANAGER_URI_NAME)}}));
            if (system_utils::isDualHostEnabled())
            {
                members.emplace_back(nlohmann::json::object(
                    {{"@odata.id",
                      boost::urls::format(
                          "/redfish/v1/Managers/{}/SerialInterfaces/IPMI-SOL1",
                          BMCWEB_REDFISH_MANAGER_URI_NAME)}}));
            }
#endif

            std::vector<std::string> tokens;
            findSerialDevice(tokens);
            for (const auto& token : tokens)
            {
                nlohmann::json& serialInterface = members.emplace_back();
                serialInterface["@odata.id"] = boost::urls::format(
                    "/redfish/v1/Managers/{}/SerialInterfaces/{}",
                    BMCWEB_REDFISH_MANAGER_URI_NAME, token);
            }

            asyncResp->res.jsonValue["Members@odata.count"] = members.size();
            asyncResp->res.jsonValue["Members"] = std::move(members);
        });

    BMCWEB_ROUTE(app, "/redfish/v1/Managers/<str>/SerialInterfaces/")
        .privileges(redfish::privileges::getSerialInterfaceCollection)
        .methods(boost::beast::http::verb::delete_)(std::bind_front(
            handleManagerSerialInterfaceCollectionDelete, std::ref(app)));

    BMCWEB_ROUTE(app, "/redfish/v1/Managers/<str>/SerialInterfaces/IPMI-SOL/")
        .privileges(redfish::privileges::getSerialInterface)
        .methods(boost::beast::http::verb::delete_)(std::bind_front(
            handleManagerSerialInterfaceCollectionDeleteSol, std::ref(app)));

    BMCWEB_ROUTE(app, "/redfish/v1/Managers/<str>/SerialInterfaces/<str>")
        .privileges(redfish::privileges::getSerialInterface)
        .methods(boost::beast::http::verb::get)(
            [&app](const crow::Request& req,
                   const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                   const std::string& managerId,
                   const std::string& serialName) {
                if (!redfish::setUpRedfishRoute(app, req, asyncResp))
                {
                    return;
                }

                if (managerId != BMCWEB_REDFISH_MANAGER_URI_NAME)
                {
                    messages::resourceNotFound(asyncResp->res, "Manager",
                                               managerId);
                    return;
                }
                asyncResp->res.clearHeader(boost::beast::http::field::allow);
                asyncResp->res.addHeader("Allow", "GET, PATCH");
                handleManagerSerialInterfaceGet(app, req, asyncResp,
                                                serialName);
            });

    BMCWEB_ROUTE(app, "/redfish/v1/Managers/<str>/SerialInterfaces/<str>/")
        .privileges(redfish::privileges::patchSerialInterface)
        .methods(
            boost::beast::http::verb::
                patch)([&app](
                           const crow::Request& req,
                           const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                           const std::string& managerId,
                           const std::string& serialName) {
            if (!redfish::setUpRedfishRoute(app, req, asyncResp))
            {
                return;
            }
            if (managerId != BMCWEB_REDFISH_MANAGER_URI_NAME)
            {
                messages::resourceNotFound(asyncResp->res, "Manager",
                                           managerId);
                return;
            }

            asyncResp->res.clearHeader(boost::beast::http::field::allow);

#ifndef ONETREE_EVB_NUVOTON_NPCM845
            if (serialName == "IPMI-SOL" ||
                (system_utils::isDualHostEnabled() &&
                 serialName == "IPMI-SOL1"))
            {
                asyncResp->res.addHeader("Allow", "GET, PATCH");

                std::string serialInterfaceService =
                    (serialName == "IPMI-SOL") ? consoleDbusService
                                               : console1DbusService;
                std::string serialInterfaceObject =
                    (serialName == "IPMI-SOL") ? consoleDbusObject
                                               : console1DbusObject;

                std::optional<std::string> bitRate;
                std::optional<std::string> vId;
                std::optional<std::string> name;
                std::optional<std::string> description;
                if (!json_util::readJsonPatch(req, asyncResp->res, "BitRate",
                                              bitRate, "Id", vId, "Name", name,
                                              "Description", description))
                {
                    return;
                }
                if (vId)
                {
                    messages::propertyNotWritable(asyncResp->res, "Id");
                    asyncResp->res.result(
                        boost::beast::http::status::bad_request);
                }
                if (name)
                {
                    messages::propertyNotWritable(asyncResp->res, "Name");
                    asyncResp->res.result(
                        boost::beast::http::status::bad_request);
                }
                if (description)
                {
                    messages::propertyNotWritable(asyncResp->res,
                                                  "Description");
                    asyncResp->res.result(
                        boost::beast::http::status::bad_request);
                }
                if (!bitRate)
                {
                    return;
                }

                if (*bitRate != "9600" && *bitRate != "19200" &&
                    *bitRate != "38400" && *bitRate != "57600" &&
                    *bitRate != "115200")
                {
                    messages::propertyValueNotInList(asyncResp->res, *bitRate,
                                                     "BitRate");
                    return;
                }

                auto applyBaud = [asyncResp, &app, &req, serialName,
                                  serialInterfaceService, serialInterfaceObject,
                                  bitRate]() {
                    uint64_t baudRate = std::stoull(*bitRate);
                    sdbusplus::asio::setProperty(
                        *crow::connections::systemBus, serialInterfaceService,
                        serialInterfaceObject, consoleDbusInterface, "Baud",
                        baudRate,
                        [&app, asyncResp, &req,
                         serialName](const boost::system::error_code& ec) {
                            if (ec)
                            {
                                BMCWEB_LOG_DEBUG("Unable to set BitRate");
                                messages::internalError(asyncResp->res);
                                return;
                            }
                            handleManagerSerialInterfaceGet(app, req, asyncResp,
                                                            serialName);
                        });
                };

                if (system_utils::isDualHostEnabled())
                {
                    service_util::resolveConsoleServiceName(
                        asyncResp, serialName,
                        [asyncResp, serialName,
                         applyBaud](const std::string& consoleMgrService) {
                            if (consoleMgrService.empty())
                            {
                                return;
                            }
                            service_util::getMaskedStatus(
                                asyncResp, consoleMgrService, "SerialInterface",
                                "Masked",
                                [asyncResp, serialName,
                                 applyBaud](bool isMasked) {
                                    if (asyncResp->res.result() !=
                                        boost::beast::http::status::ok)
                                    {
                                        BMCWEB_LOG_ERROR(
                                            "getMaskedStatus failed for SerialInterface {}, response already has error",
                                            serialName);
                                        return;
                                    }
                                    if (isMasked)
                                    {
                                        messages::serviceDisabled(
                                            asyncResp->res,
                                            "/redfish/v1/Managers/" +
                                                std::string(
                                                    BMCWEB_REDFISH_MANAGER_URI_NAME) +
                                                "/SerialInterfaces/" +
                                                serialName);
                                        return;
                                    }
                                    applyBaud();
                                });
                        });
                    return;
                }

                std::string consoleMgrService =
                    (serialName == "IPMI-SOL") ? consoleServiceName
                                               : console1ServiceName;
                service_util::getMaskedStatus(
                    asyncResp, consoleMgrService, "SerialInterface", "Masked",
                    [asyncResp, serialName, applyBaud](bool isMasked) {
                        if (asyncResp->res.result() !=
                            boost::beast::http::status::ok)
                        {
                            BMCWEB_LOG_ERROR(
                                "getMaskedStatus failed for SerialInterface {}, response already has error",
                                serialName);
                            return;
                        }
                        if (isMasked)
                        {
                            messages::serviceDisabled(
                                asyncResp->res,
                                "/redfish/v1/Managers/" +
                                    std::string(
                                        BMCWEB_REDFISH_MANAGER_URI_NAME) +
                                    "/SerialInterfaces/" + serialName);
                            return;
                        }
                        applyBaud();
                    });
                return;
            }
#else
            if (serialName == "IPMI-SOL" || serialName == "IPMI-SOL1")
            {
                messages::resourceNotFound(asyncResp->res, "SerialInterface",
                                           serialName);
                return;
            }
#endif

            if ((!isSerialDeviceExists(serialName)) ||
                (!isDeviceEnabled(serialName)))
            {
                messages::resourceNotFound(asyncResp->res, "SerialInterfaces",
                                           serialName);
                return;
            }

            asyncResp->res.addHeader("Allow", "GET, PATCH");

            std::optional<std::string> bitrate;
            std::optional<std::string> databits;
            std::optional<std::string> flowcontrol;
            std::optional<std::string> parity;
            std::optional<std::string> stopbits;
            std::optional<bool> interfaceEnabled;
            std::optional<std::string> id;
            std::optional<std::string> name;
            std::optional<std::string> description;

            if (!json_util::readJsonPatch(
                    req, asyncResp->res, "BitRate", bitrate, "DataBits",
                    databits, "FlowControl", flowcontrol, "InterfaceEnabled",
                    interfaceEnabled, "Parity", parity, "StopBits", stopbits,
                    "Id", id, "Name", name, "Description", description))
            {
                return;
            }

            bool badProp = false;
            if (id)
            {
                messages::propertyNotWritable(asyncResp->res, "Id");
                badProp = true;
            }
            if (name)
            {
                messages::propertyNotWritable(asyncResp->res, "Name");
                badProp = true;
            }
            if (description)
            {
                messages::propertyNotWritable(asyncResp->res, "Description");
                badProp = true;
            }
            if (badProp)
            {
                asyncResp->res.result(boost::beast::http::status::bad_request);
                return;
            }

            if (bitrate || databits)
            {
                std::string sttyCmd = "stty -a -F /dev/" + serialName;
                std::string currentBitRate;
                std::string currentDataBits;
                SttyValueCmd(sttyCmd, "speed ", currentBitRate);
                SttyValueCmd(sttyCmd, "cs", currentDataBits);

                bool unsupport = false;
                if (bitrate && currentBitRate.empty())
                {
                    messages::propertyUnknown(asyncResp->res, "BitRate");
                    unsupport = true;
                }
                if (databits && currentDataBits.empty())
                {
                    messages::propertyUnknown(asyncResp->res, "DataBits");
                    unsupport = true;
                }
                if (unsupport)
                {
                    asyncResp->res.result(
                        boost::beast::http::status::bad_request);
                    return;
                }
            }

            char cmd[150];
            snprintf(cmd, sizeof(cmd), "stty -F /dev/%s ", serialName.c_str());

            if (bitrate)
            {
                if (*bitrate == "1200" || *bitrate == "2400" ||
                    *bitrate == "4800" || *bitrate == "9600" ||
                    *bitrate == "19200" || *bitrate == "38400" ||
                    *bitrate == "57600" || *bitrate == "115200" ||
                    *bitrate == "230400")
                {
                    sprintf(cmd + strlen(cmd), "ispeed %s ospeed %s ",
                            bitrate->c_str(), bitrate->c_str());
                }
                else
                {
                    messages::propertyValueNotInList(asyncResp->res, *bitrate,
                                                     "BitRate");
                    return;
                }
            }

            if (databits)
            {
                if (*databits == "5" || *databits == "6" || *databits == "7" ||
                    *databits == "8")
                {
                    sprintf(cmd + strlen(cmd), "cs%s ", databits->c_str());
                }
                else
                {
                    messages::propertyValueNotInList(asyncResp->res, *databits,
                                                     "DataBits");
                    return;
                }
            }

            if (flowcontrol)
            {
                if (*flowcontrol == "Software")
                {
                    sprintf(cmd + strlen(cmd), "ixon ");
                }
                else if (*flowcontrol == "Hardware")
                {
                    sprintf(cmd + strlen(cmd), "crtscts -ixon ");
                }
                else if (*flowcontrol == "None")
                {
                    sprintf(cmd + strlen(cmd), "-crtscts -ixon ");
                }
                else
                {
                    messages::propertyValueNotInList(
                        asyncResp->res, *flowcontrol, "FlowControl");
                    return;
                }
            }

            if (interfaceEnabled)
            {
                std::string serviceName =
                    "obmc-console@" + serialName + ".service";
                std::string checkCmd = "systemctl show " + serviceName +
                                       " --property=ConditionResult --value";
                std::string conditionResult;
                char buffer[128];

                FILE* condPipe = safe_popen(checkCmd.c_str(), "r");
                if (condPipe != nullptr)
                {
                    if (fgets(buffer, sizeof(buffer), condPipe) != nullptr)
                    {
                        conditionResult = buffer;
                        conditionResult.erase(
                            conditionResult.find_last_not_of(" \n\r\t") + 1);
                    }
                    pclose(condPipe);
                }

                if (!conditionResult.empty() && conditionResult == "no")
                {
                    BMCWEB_LOG_ERROR("Cannot start {} - unmet condition check",
                                     serviceName);
                    messages::propertyValueExternalConflict(
                        asyncResp->res, "InterfaceEnabled", serialName);
                    return;
                }

                std::string statusCmd =
                    "systemctl is-active " + serviceName + " 2>/dev/null";
                int currentStatus = std::system(statusCmd.c_str());
                bool isCurrentlyActive = (currentStatus == 0);

                if ((*interfaceEnabled && isCurrentlyActive) ||
                    (!(*interfaceEnabled) && !isCurrentlyActive))
                {
                    BMCWEB_LOG_DEBUG(
                        "Service {} is already in the desired state, no operation needed",
                        serviceName);
                    messages::noOperation(asyncResp->res);
                    return;
                }

                char enableCmd[100];
                if (*interfaceEnabled)
                {
                    snprintf(enableCmd, sizeof(enableCmd),
                             "systemctl start obmc-console@%s.service",
                             serialName.c_str());
                }
                else
                {
                    snprintf(enableCmd, sizeof(enableCmd),
                             "systemctl stop obmc-console@%s.service",
                             serialName.c_str());
                }

                int serviceCmdResult = safe_system(enableCmd);
                if (serviceCmdResult != 0)
                {
                    BMCWEB_LOG_ERROR(
                        "Failed to {} service obmc-console@{}.service. Command failed with exit code: {}",
                        (*interfaceEnabled ? "start" : "stop"), serialName,
                        serviceCmdResult);
                    messages::internalError(asyncResp->res);
                    return;
                }
            }

            if (parity)
            {
                if (*parity == "None")
                {
                    sprintf(cmd + strlen(cmd), "-parenb ");
                }
                else if (*parity == "Odd")
                {
                    sprintf(cmd + strlen(cmd), "parenb parodd ");
                }
                else if (*parity == "Even")
                {
                    sprintf(cmd + strlen(cmd), "parenb -parodd ");
                }
                else
                {
                    messages::propertyValueNotInList(asyncResp->res, *parity,
                                                     "Parity");
                    return;
                }
            }

            if (stopbits)
            {
                if (*stopbits == "1")
                {
                    sprintf(cmd + strlen(cmd), "-cstopb ");
                }
                else if (*stopbits == "2")
                {
                    sprintf(cmd + strlen(cmd), "cstopb ");
                }
                else
                {
                    messages::propertyValueNotInList(asyncResp->res, *stopbits,
                                                     "StopBits");
                    return;
                }
            }

            int result = safe_system(cmd);
            if (result != 0)
            {
                BMCWEB_LOG_ERROR(
                    "Failed to configure serial port {}. stty command failed with exit code: {}",
                    serialName, result);
                messages::internalError(asyncResp->res);
                return;
            }

            asyncResp->res.result(boost::beast::http::status::no_content);
        });

    BMCWEB_ROUTE(app, "/redfish/v1/Managers/<str>/SerialInterfaces/<str>/")
        .privileges(redfish::privileges::getSerialInterface)
        .methods(boost::beast::http::verb::post, boost::beast::http::verb::put,
                 boost::beast::http::verb::delete_)(
            [&app](const crow::Request& req,
                   const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                   const std::string& managerId,
                   const std::string& serialName) {
                asyncResp->res.clearHeader(boost::beast::http::field::allow);

                if (!redfish::setUpRedfishRoute(app, req, asyncResp))
                {
                    return;
                }
                if (managerId != BMCWEB_REDFISH_MANAGER_URI_NAME)
                {
                    messages::resourceNotFound(asyncResp->res, "Manager",
                                               managerId);
                    return;
                }

#ifndef ONETREE_EVB_NUVOTON_NPCM845
                if (serialName == "IPMI-SOL" ||
                    (system_utils::isDualHostEnabled() &&
                     serialName == "IPMI-SOL1"))
                {
                    asyncResp->res.addHeader("Allow", "GET, PATCH");
                    messages::operationNotAllowed(asyncResp->res);
                    return;
                }
#else
                if (serialName == "IPMI-SOL" || serialName == "IPMI-SOL1")
                {
                    messages::resourceNotFound(asyncResp->res,
                                               "SerialInterface", serialName);
                    return;
                }
#endif

                if (!isSerialDeviceExists(serialName))
                {
                    messages::resourceNotFound(asyncResp->res,
                                               "SerialInterfaces", serialName);
                    return;
                }

                asyncResp->res.addHeader("Allow", "GET, PATCH");
                messages::operationNotAllowed(asyncResp->res);
            });
}

inline void requestRoutesSerialConsoleLog(App& app)
{
    BMCWEB_ROUTE(
        app, "/redfish/v1/Managers/<str>/SerialInterfaces/<str>/ConsoleLog/")
        .privileges(redfish::privileges::getSerialInterface)
        .methods(boost::beast::http::verb::get)(
            [&app](const crow::Request& /*req*/,
                   const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                   const std::string& managerId,
                   const std::string& resourceName) {
                if (managerId != BMCWEB_REDFISH_MANAGER_URI_NAME)
                {
                    messages::resourceNotFound(asyncResp->res, "Manager",
                                               managerId);
                    return;
                }
                std::filesystem::path logDir = "/var/log";
                for (const std::filesystem::directory_entry& dirEnt :
                     std::filesystem::directory_iterator(logDir))
                {
                    std::string filename = dirEnt.path().filename();
                    if (boost::starts_with(filename,
                                           obmcConsoleLogFilePrefix) &&
                        !boost::ends_with(filename,
                                          obmcConsoleLogFileRotatedSuffix) &&
                        filename.find(resourceName) != std::string::npos)
                    {
                        asyncResp->res.addHeader("Content-Type", "text/plain");
                        std::string contentDispositionParam =
                            "attachment; filename=\"" + resourceName + "\"";
                        asyncResp->res.addHeader("Content-Disposition",
                                                 contentDispositionParam);

                        // Build the entire response as one string
                        std::string responseContent;

                        std::string rotateFileName =
                            filename + obmcConsoleLogFileRotatedSuffix;
                        std::ifstream logStream(logDir / rotateFileName);
                        if (logStream.is_open())
                        {
                            std::string line;
                            while (std::getline(logStream, line))
                            {
                                responseContent += line + "\n";
                            }
                            logStream.close();
                        }

                        logStream.open(logDir / filename, std::ifstream::in);
                        if (!logStream.is_open())
                        {
                            messages::internalError(asyncResp->res);
                            asyncResp->res.jsonValue["error"]["message"] =
                                "Failed to open " + resourceName +
                                "'s log files";
                            return;
                        }
                        else
                        {
                            std::string line;
                            while (std::getline(logStream, line))
                            {
                                responseContent += line + "\n";
                            }
                            logStream.close();
                        }

                        // Write the entire content at once
                        asyncResp->res.write(std::move(responseContent));
                        return;
                    }
                }

                messages::resourceNotFound(
                    asyncResp->res, "#SerialInterfaces.v1_1_5.SerialInterfaces",
                    resourceName);
                return;
            });
}

} // namespace redfish
