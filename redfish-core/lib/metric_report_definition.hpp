// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors
#pragma once

#include "app.hpp"
#include "async_resp.hpp"
#include "dbus_singleton.hpp"
#include "dbus_utility.hpp"
#include "error_messages.hpp"
#include "generated/enums/metric_report_definition.hpp"
#include "generated/enums/resource.hpp"
#include "http_request.hpp"
#include "http_response.hpp"
#include "logging.hpp"
#include "query.hpp"
#include "registries/privilege_registry.hpp"
#include "sensors.hpp"
#include "utils/collection.hpp"
#include "utils/dbus_utils.hpp"
#include "utils/json_utils.hpp"
#include "utils/telemetry_utils.hpp"
#include "utils/time_utils.hpp"

#include <asm-generic/errno.h>
#include <systemd/sd-bus.h>

#include <boost/asio/post.hpp>
#include <boost/beast/http/field.hpp>
#include <boost/beast/http/status.hpp>
#include <boost/beast/http/verb.hpp>
#include <boost/container/flat_map.hpp>
#include <boost/container/flat_set.hpp>
#include <boost/url/format.hpp>
#include <boost/url/url.hpp>
#include <nlohmann/json.hpp>
#include <sdbusplus/message.hpp>
#include <sdbusplus/message/native_types.hpp>
#include <sdbusplus/unpack_properties.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <variant>
#include <vector>

namespace redfish
{

namespace telemetry
{

using ReadingParameters = std::vector<std::tuple<
    std::vector<std::tuple<sdbusplus::message::object_path, std::string>>,
    std::string, std::string, uint64_t>>;

enum class AddReportType
{
    create,
    replace
};

class ErrorVerificator
{
  public:
    ErrorVerificator(
        crow::Response& resIn, boost::system::error_code ecIn,
        const sdbusplus::message_t& msgIn = sdbusplus::message_t()) :
        res(resIn), ec(ecIn), msg(msgIn)
    {}

    bool verifyId(const std::optional<std::string>& id)
    {
        if (id && ec == boost::system::errc::invalid_argument &&
            getError() == "Id")
        {
            messages::propertyValueIncorrect(res, *id, "Id");
            return false;
        }

        return true;
    }

    bool verifyName(const std::optional<std::string>& name)
    {
        if (name && ec == boost::system::errc::invalid_argument &&
            getError() == "Name")
        {
            messages::propertyValueIncorrect(res, *name, "Name");
            return false;
        }

        return true;
    }

    bool verifyReportingType(const std::optional<std::string>& reportingType)
    {
        if (reportingType && ec == boost::system::errc::invalid_argument &&
            getError() == "ReportingType")
        {
            messages::propertyValueIncorrect(res, *reportingType,
                                             "MetricReportDefinitionType");
            return false;
        }

        return true;
    }

    bool verifyAppendLimit(const std::optional<uint64_t>& appendLimit)
    {
        if (appendLimit && ec == boost::system::errc::invalid_argument &&
            getError() == "AppendLimit")
        {
            messages::propertyValueIncorrect(res, std::to_string(*appendLimit),
                                             "AppendLimit");
            return false;
        }

        return true;
    }

    bool verifyReportActions(
        const std::optional<std::vector<std::string>>& reportActions)
    {
        if (reportActions && ec == boost::system::errc::invalid_argument &&
            getError() == "ReportActions")
        {
            nlohmann::json tmp = nlohmann::json::array_t{*reportActions};
            messages::propertyValueIncorrect(res, tmp.dump(), "ReportActions");
            return false;
        }

        return true;
    }

    bool verifyRecurrenceInterval(
        const std::optional<std::string>& recurrenceIntervalStr)
    {
        if (recurrenceIntervalStr &&
            ec == boost::system::errc::invalid_argument &&
            getError() == "Interval")
        {
            messages::propertyValueIncorrect(res, *recurrenceIntervalStr,
                                             "RecurrenceInterval");
            return false;
        }

        return true;
    }

    bool verifyReportUpdates(const std::optional<std::string>& reportUpdates)
    {
        if (reportUpdates && ec == boost::system::errc::invalid_argument &&
            getError() == "ReportUpdates")
        {
            messages::propertyValueIncorrect(res, *reportUpdates,
                                             "ReportUpdates");
            return false;
        }

        return true;
    }

    bool verifyReadingParameters(
        const std::optional<std::vector<nlohmann::json::object_t>>&
            redfishMetrics)
    {
        if (redfishMetrics && ec == boost::system::errc::invalid_argument &&
            getError().starts_with("ReadingParameters"))
        {
            nlohmann::json readingParameters = nlohmann::json::array();
            readingParameters = *redfishMetrics;

            messages::propertyValueIncorrect(res, readingParameters.dump(),
                                             "MetricProperties");
            return false;
        }

        return true;
    }

    bool verify(const std::optional<std::string>& id)
    {
        if ((ec.value() == EBADR ||
             ec == boost::system::errc::host_unreachable))
        {
            messages::resourceNotFound(res, "MetricReportDefinition",
                                       id.value_or(""));
            return false;
        }

        if (ec == boost::system::errc::file_exists)
        {
            messages::resourceAlreadyExists(res, "MetricReportDefinition", "Id",
                                            id.value_or(""));
            return false;
        }

        if (ec == boost::system::errc::too_many_files_open)
        {
            messages::createLimitReachedForResource(res);
            return false;
        }

        if (ec)
        {
            messages::internalError(res);
            BMCWEB_LOG_ERROR("respHandler DBus error {}", ec);
            return false;
        }

        return true;
    }

  private:
    std::string_view getError() const
    {
        const sd_bus_error* dbusError = msg.get_error();
        if (dbusError == nullptr)
        {
            return "";
        }

        return dbusError->message;
    }

    crow::Response& res;
    boost::system::error_code ec;
    const sdbusplus::message_t& msg;
};

inline metric_report_definition::ReportActionsEnum toRedfishReportAction(
    std::string_view dbusValue)
{
    if (dbusValue ==
        "xyz.openbmc_project.Telemetry.Report.ReportActions.EmitsReadingsUpdate")
    {
        return metric_report_definition::ReportActionsEnum::RedfishEvent;
    }
    if (dbusValue ==
        "xyz.openbmc_project.Telemetry.Report.ReportActions.LogToMetricReportsCollection")
    {
        return metric_report_definition::ReportActionsEnum::
            LogToMetricReportsCollection;
    }
    return metric_report_definition::ReportActionsEnum::Invalid;
}

inline std::string toDbusReportAction(std::string_view redfishValue)
{
    if (redfishValue == "RedfishEvent")
    {
        return "xyz.openbmc_project.Telemetry.Report.ReportActions.EmitsReadingsUpdate";
    }
    if (redfishValue == "LogToMetricReportsCollection")
    {
        return "xyz.openbmc_project.Telemetry.Report.ReportActions.LogToMetricReportsCollection";
    }
    return "";
}

inline metric_report_definition::MetricReportDefinitionType
    toRedfishReportingType(std::string_view dbusValue)
{
    if (dbusValue ==
        "xyz.openbmc_project.Telemetry.Report.ReportingType.OnChange")
    {
        return metric_report_definition::MetricReportDefinitionType::OnChange;
    }
    if (dbusValue ==
        "xyz.openbmc_project.Telemetry.Report.ReportingType.OnRequest")
    {
        return metric_report_definition::MetricReportDefinitionType::OnRequest;
    }
    if (dbusValue ==
        "xyz.openbmc_project.Telemetry.Report.ReportingType.Periodic")
    {
        return metric_report_definition::MetricReportDefinitionType::Periodic;
    }
    return metric_report_definition::MetricReportDefinitionType::Invalid;
}

inline std::string toDbusReportingType(std::string_view redfishValue)
{
    if (redfishValue == "OnChange")
    {
        return "xyz.openbmc_project.Telemetry.Report.ReportingType.OnChange";
    }
    if (redfishValue == "OnRequest")
    {
        return "xyz.openbmc_project.Telemetry.Report.ReportingType.OnRequest";
    }
    if (redfishValue == "Periodic")
    {
        return "xyz.openbmc_project.Telemetry.Report.ReportingType.Periodic";
    }
    return "";
}

inline metric_report_definition::CollectionTimeScope
    toRedfishCollectionTimeScope(std::string_view dbusValue)
{
    if (dbusValue ==
        "xyz.openbmc_project.Telemetry.Report.CollectionTimescope.Point")
    {
        return metric_report_definition::CollectionTimeScope::Point;
    }
    if (dbusValue ==
        "xyz.openbmc_project.Telemetry.Report.CollectionTimescope.Interval")
    {
        return metric_report_definition::CollectionTimeScope::Interval;
    }
    if (dbusValue ==
        "xyz.openbmc_project.Telemetry.Report.CollectionTimescope.StartupInterval")
    {
        return metric_report_definition::CollectionTimeScope::StartupInterval;
    }
    return metric_report_definition::CollectionTimeScope::Invalid;
}

inline std::string toDbusCollectionTimeScope(std::string_view redfishValue)
{
    if (redfishValue == "Point")
    {
        return "xyz.openbmc_project.Telemetry.Report.CollectionTimescope.Point";
    }
    if (redfishValue == "Interval")
    {
        return "xyz.openbmc_project.Telemetry.Report.CollectionTimescope.Interval";
    }
    if (redfishValue == "StartupInterval")
    {
        return "xyz.openbmc_project.Telemetry.Report.CollectionTimescope.StartupInterval";
    }
    return "";
}

inline metric_report_definition::ReportUpdatesEnum toRedfishReportUpdates(
    std::string_view dbusValue)
{
    if (dbusValue ==
        "xyz.openbmc_project.Telemetry.Report.ReportUpdates.Overwrite")
    {
        return metric_report_definition::ReportUpdatesEnum::Overwrite;
    }
    if (dbusValue ==
        "xyz.openbmc_project.Telemetry.Report.ReportUpdates.AppendWrapsWhenFull")
    {
        return metric_report_definition::ReportUpdatesEnum::AppendWrapsWhenFull;
    }
    if (dbusValue ==
        "xyz.openbmc_project.Telemetry.Report.ReportUpdates.AppendStopsWhenFull")
    {
        return metric_report_definition::ReportUpdatesEnum::AppendStopsWhenFull;
    }
    return metric_report_definition::ReportUpdatesEnum::Invalid;
}

inline std::string toDbusReportUpdates(std::string_view redfishValue)
{
    if (redfishValue == "Overwrite")
    {
        return "xyz.openbmc_project.Telemetry.Report.ReportUpdates.Overwrite";
    }
    if (redfishValue == "AppendWrapsWhenFull")
    {
        return "xyz.openbmc_project.Telemetry.Report.ReportUpdates.AppendWrapsWhenFull";
    }
    if (redfishValue == "AppendStopsWhenFull")
    {
        return "xyz.openbmc_project.Telemetry.Report.ReportUpdates.AppendStopsWhenFull";
    }
    return "";
}

inline std::optional<nlohmann::json::array_t> getLinkedTriggers(
    std::span<const sdbusplus::message::object_path> triggerPaths)
{
    nlohmann::json::array_t triggers;

    for (const sdbusplus::message::object_path& path : triggerPaths)
    {
        if (path.parent_path() !=
            "/xyz/openbmc_project/Telemetry/Triggers/TelemetryService")
        {
            BMCWEB_LOG_ERROR("Property Triggers contains invalid value: {}",
                             path.str);
            return std::nullopt;
        }

        std::string id = path.filename();
        if (id.empty())
        {
            BMCWEB_LOG_ERROR("Property Triggers contains invalid value: {}",
                             path.str);
            return std::nullopt;
        }
        nlohmann::json::object_t trigger;
        trigger["@odata.id"] =
            boost::urls::format("/redfish/v1/TelemetryService/Triggers/{}", id);
        triggers.emplace_back(std::move(trigger));
    }

    return triggers;
}

inline void fillReportDefinition(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp, const std::string& id,
    const dbus::utility::DBusPropertiesMap& properties)
{
    std::vector<std::string> reportActions;
    ReadingParameters readingParams;
    std::string reportingType;
    std::string reportUpdates;
    std::string name;
    uint64_t appendLimit = 0;
    uint64_t interval = 0;
    bool enabled = false;
    std::vector<sdbusplus::message::object_path> triggers;

    const bool success = sdbusplus::unpackPropertiesNoThrow(
        dbus_utils::UnpackErrorPrinter(), properties, "ReportingType",
        reportingType, "Interval", interval, "ReportActions", reportActions,
        "ReportUpdates", reportUpdates, "AppendLimit", appendLimit,
        "ReadingParameters", readingParams, "Name", name, "Enabled", enabled,
        "Triggers", triggers);

    if (!success)
    {
        messages::internalError(asyncResp->res);
        return;
    }

    metric_report_definition::MetricReportDefinitionType redfishReportingType =
        toRedfishReportingType(reportingType);
    if (redfishReportingType ==
        metric_report_definition::MetricReportDefinitionType::Invalid)
    {
        messages::internalError(asyncResp->res);
        return;
    }

    asyncResp->res.jsonValue["MetricReportDefinitionType"] =
        redfishReportingType;

    std::optional<nlohmann::json::array_t> linkedTriggers =
        getLinkedTriggers(triggers);
    if (!linkedTriggers)
    {
        messages::internalError(asyncResp->res);
        return;
    }

    asyncResp->res.jsonValue["Links"]["Triggers"] = std::move(*linkedTriggers);

    nlohmann::json::array_t redfishReportActions;
    for (const std::string& action : reportActions)
    {
        metric_report_definition::ReportActionsEnum redfishAction =
            toRedfishReportAction(action);
        if (redfishAction ==
            metric_report_definition::ReportActionsEnum::Invalid)
        {
            messages::internalError(asyncResp->res);
            return;
        }

        redfishReportActions.emplace_back(redfishAction);
    }

    asyncResp->res.jsonValue["ReportActions"] = std::move(redfishReportActions);

    nlohmann::json::array_t metrics;
    for (const auto& [sensorData, collectionFunction, collectionTimeScope,
                      collectionDuration] : readingParams)
    {
        nlohmann::json::array_t metricProperties;

        for (const auto& [sensorPath, sensorMetadata] : sensorData)
        {
            metricProperties.emplace_back(sensorMetadata);
        }

        nlohmann::json::object_t metric;

        metric_report_definition::CalculationAlgorithmEnum
            redfishCollectionFunction =
                telemetry::toRedfishCollectionFunction(collectionFunction);
        if (redfishCollectionFunction ==
            metric_report_definition::CalculationAlgorithmEnum::Invalid)
        {
            messages::internalError(asyncResp->res);
            return;
        }
        metric["CollectionFunction"] = redfishCollectionFunction;

        metric_report_definition::CollectionTimeScope
            redfishCollectionTimeScope =
                toRedfishCollectionTimeScope(collectionTimeScope);
        if (redfishCollectionTimeScope ==
            metric_report_definition::CollectionTimeScope::Invalid)
        {
            messages::internalError(asyncResp->res);
            return;
        }
        metric["CollectionTimeScope"] = redfishCollectionTimeScope;

        metric["MetricProperties"] = std::move(metricProperties);
        metric["CollectionDuration"] = time_utils::toDurationString(
            std::chrono::milliseconds(collectionDuration));
        metrics.emplace_back(std::move(metric));
    }
    asyncResp->res.jsonValue["Metrics"] = std::move(metrics);

    if (enabled)
    {
        asyncResp->res.jsonValue["Status"]["State"] = resource::State::Enabled;
    }
    else
    {
        asyncResp->res.jsonValue["Status"]["State"] = resource::State::Disabled;
    }

    metric_report_definition::ReportUpdatesEnum redfishReportUpdates =
        toRedfishReportUpdates(reportUpdates);
    if (redfishReportUpdates ==
        metric_report_definition::ReportUpdatesEnum::Invalid)
    {
        messages::internalError(asyncResp->res);
        return;
    }
    asyncResp->res.jsonValue["ReportUpdates"] = redfishReportUpdates;

    asyncResp->res.jsonValue["MetricReportDefinitionEnabled"] = enabled;
    asyncResp->res.jsonValue["AppendLimit"] = appendLimit;
    asyncResp->res.jsonValue["Name"] = name;
    asyncResp->res.jsonValue["Schedule"]["RecurrenceInterval"] =
        time_utils::toDurationString(std::chrono::milliseconds(interval));
    asyncResp->res.jsonValue["@odata.type"] =
        json_util::odataType("MetricReportDefinition");
    asyncResp->res.jsonValue["@odata.id"] = boost::urls::format(
        "/redfish/v1/TelemetryService/MetricReportDefinitions/{}", id);
    asyncResp->res.jsonValue["Id"] = id;
    asyncResp->res.jsonValue["MetricReport"]["@odata.id"] = boost::urls::format(
        "/redfish/v1/TelemetryService/MetricReports/{}", id);
}

struct AddReportArgs
{
    struct MetricArgs
    {
        std::vector<std::string> uris;
        std::string collectionFunction;
        std::string collectionTimeScope;
        uint64_t collectionDuration = 0;
    };

    std::string id;
    std::string name;
    std::string reportingType;
    std::string reportUpdates;
    uint64_t appendLimit = std::numeric_limits<uint64_t>::max();
    std::vector<std::string> reportActions;
    uint64_t interval = std::numeric_limits<uint64_t>::max();
    std::vector<MetricArgs> metrics;
    bool metricReportDefinitionEnabled = true;
};

inline bool toDbusReportActions(crow::Response& res,
                                const std::vector<std::string>& actions,
                                std::vector<std::string>& outReportActions)
{
    size_t index = 0;
    for (const std::string& action : actions)
    {
        std::string dbusReportAction = toDbusReportAction(action);
        if (dbusReportAction.empty())
        {
            messages::propertyValueNotInList(
                res, action, "ReportActions/" + std::to_string(index));
            return false;
        }

        outReportActions.emplace_back(std::move(dbusReportAction));
        index++;
    }
    return true;
}

inline bool getUserMetric(crow::Response& res, nlohmann::json::object_t& metric,
                          AddReportArgs::MetricArgs& metricArgs)
{
    std::optional<std::vector<std::string>> uris;
    std::optional<std::string> collectionDurationStr;
    std::optional<std::string> collectionFunction;
    std::optional<std::string> collectionTimeScopeStr;

    if (!json_util::readJsonObject(                        //
            metric, res,                                   //
            "MetricProperties", uris,                      //
            "CollectionFunction", collectionFunction,      //
            "CollectionTimeScope", collectionTimeScopeStr, //
            "CollectionDuration", collectionDurationStr    //
            ))
    {
        return false;
    }

    if (uris)
    {
        metricArgs.uris = std::move(*uris);
    }

    if (collectionFunction)
    {
        std::string dbusCollectionFunction =
            telemetry::toDbusCollectionFunction(*collectionFunction);
        if (dbusCollectionFunction.empty())
        {
            messages::propertyValueIncorrect(res, "CollectionFunction",
                                             *collectionFunction);
            return false;
        }
        metricArgs.collectionFunction = std::move(dbusCollectionFunction);
    }

    if (collectionTimeScopeStr)
    {
        std::string dbusCollectionTimeScope =
            toDbusCollectionTimeScope(*collectionTimeScopeStr);
        if (dbusCollectionTimeScope.empty())
        {
            messages::propertyValueIncorrect(res, "CollectionTimeScope",
                                             *collectionTimeScopeStr);
            return false;
        }
        metricArgs.collectionTimeScope = std::move(dbusCollectionTimeScope);
    }

    if (collectionDurationStr)
    {
        std::optional<std::chrono::milliseconds> duration =
            time_utils::fromDurationString(*collectionDurationStr);

        if (!duration || duration->count() < 0)
        {
            messages::propertyValueIncorrect(res, "CollectionDuration",
                                             *collectionDurationStr);
            return false;
        }

        metricArgs.collectionDuration =
            static_cast<uint64_t>(duration->count());
    }

    return true;
}

inline bool getValidationDuration(
    crow::Response& res, nlohmann::json::object_t& metric,
    std::optional<std::string> scheduleDurationStr)
{
    std::optional<std::vector<std::string>> uris;
    std::optional<std::string> collectionDurationStr;
    std::optional<std::string> collectionFunction;
    std::optional<std::string> collectionTimeScopeStr;

    if (!json_util::readJsonObject(                        //
            metric, res,                                   //
            "MetricProperties", uris,                      //
            "CollectionFunction", collectionFunction,      //
            "CollectionTimeScope", collectionTimeScopeStr, //
            "CollectionDuration", collectionDurationStr    //
            ))
    {
        return false;
    }
    if (!collectionDurationStr || !scheduleDurationStr)
    {
        return true;
    }

    std::optional<std::chrono::milliseconds> collectionDuration =
        time_utils::fromDurationString(*collectionDurationStr);

    std::optional<std::chrono::milliseconds> scheduleDuration =
        time_utils::fromDurationString(*scheduleDurationStr);

    if (collectionDurationStr && !collectionDuration)
    {
        messages::propertyValueFormatError(res, *collectionDurationStr,
                                           "CollectionDuration");
    }

    if (scheduleDurationStr && !scheduleDuration)
    {
        messages::propertyValueFormatError(res, *scheduleDurationStr,
                                           "RecurrenceInterval");
    }

    if ((collectionDurationStr && !collectionDuration) ||
        (scheduleDurationStr && !scheduleDuration))
    {
        return false;
    }

    if (scheduleDuration->count() < collectionDuration->count())
    {
        messages::propertyValueConflict(res, "CollectionDuration",
                                        "RecurrenceInterval");
        return false;
    }
    return true;
}

inline bool validateDuration(crow::Response& res,
                             std::span<nlohmann::json::object_t> metric,
                             std::optional<std::string> scheduleDurationStr)
{
    for (nlohmann::json::object_t& m : metric)
    {
        if (!getValidationDuration(res, m, scheduleDurationStr))
        {
            return false;
        }
    }
    return true;
}

inline bool getUserMetrics(crow::Response& res,
                           std::span<nlohmann::json::object_t> metrics,
                           std::vector<AddReportArgs::MetricArgs>& result)
{
    result.reserve(metrics.size());

    for (nlohmann::json::object_t& m : metrics)
    {
        AddReportArgs::MetricArgs metricArgs;

        if (!getUserMetric(res, m, metricArgs))
        {
            return false;
        }

        result.emplace_back(std::move(metricArgs));
    }

    return true;
}

class ReportUserArgs
{
  public:
    bool getUserParameters(crow::Response& res, const crow::Request& req,
                           AddReportArgs& args)
    {
        if (!json_util::readJsonPatch(                              //
                req, res,                                           //
                "Id", id,                                           //
                "Name", name,                                       //
                "Metrics", metrics,                                 //
                "MetricReportDefinitionType", reportingTypeStr,     //
                "ReportUpdates", reportUpdatesStr,                  //
                "AppendLimit", appendLimit,                         //
                "ReportActions", reportActionsStr,                  //
                "Schedule/RecurrenceInterval", scheduleDurationStr, //
                "MetricReportDefinitionEnabled",
                metricReportDefinitionEnabled                       //
                ))
        {
            return false;
        }

        if (id)
        {
            constexpr const char* allowedCharactersInId =
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_";
            if (id->empty() || id->find_first_not_of(allowedCharactersInId) !=
                                   std::string::npos)
            {
                messages::propertyValueIncorrect(res, "Id", *id);
                return false;
            }
            args.id = *id;
        }

        if (name)
        {
            args.name = *name;
        }

        if (reportingTypeStr)
        {
            std::string dbusReportingType =
                toDbusReportingType(*reportingTypeStr);
            if (dbusReportingType.empty())
            {
                messages::propertyValueNotInList(res, *reportingTypeStr,
                                                 "MetricReportDefinitionType");
                return false;
            }
            args.reportingType = std::move(dbusReportingType);
        }

        if (reportUpdatesStr)
        {
            std::string dbusReportUpdates =
                toDbusReportUpdates(*reportUpdatesStr);
            if (dbusReportUpdates.empty())
            {
                messages::propertyValueNotInList(res, *reportUpdatesStr,
                                                 "ReportUpdates");
                return false;
            }
            args.reportUpdates = std::move(dbusReportUpdates);
        }

        if (appendLimit)
        {
            args.appendLimit = *appendLimit;
        }

        if (metricReportDefinitionEnabled)
        {
            args.metricReportDefinitionEnabled = *metricReportDefinitionEnabled;
        }

        if (reportActionsStr &&
            !toDbusReportActions(res, *reportActionsStr, args.reportActions))
        {
            return false;
        }

        if (reportingTypeStr == "Periodic")
        {
            if (!scheduleDurationStr)
            {
                messages::createFailedMissingReqProperties(res, "Schedule");
                return false;
            }

            std::optional<std::chrono::milliseconds> durationNum =
                time_utils::fromDurationString(*scheduleDurationStr);
            if (!durationNum || durationNum->count() < 0)
            {
                messages::propertyValueIncorrect(res, "RecurrenceInterval",
                                                 *scheduleDurationStr);
                return false;
            }
            args.interval = static_cast<uint64_t>(durationNum->count());
        }

        if (metrics)
        {
            if (scheduleDurationStr)
            {
                std::optional<std::vector<nlohmann::json::object_t>>
                    updatedMetrics;
                updatedMetrics = metrics;

                if (!validateDuration(res, *updatedMetrics,
                                      scheduleDurationStr))
                {
                    return false;
                }
            }

            if (!getUserMetrics(res, *metrics, args.metrics))
            {
                return false;
            }
        }

        return true;
    }

    std::optional<std::string> id;
    std::optional<std::string> name;
    std::optional<std::string> reportingTypeStr;
    std::optional<std::string> reportUpdatesStr;
    std::optional<uint64_t> appendLimit;
    std::optional<bool> metricReportDefinitionEnabled;
    std::optional<std::vector<nlohmann::json::object_t>> metrics;
    std::optional<std::vector<std::string>> reportActionsStr;
    std::optional<nlohmann::json> schedule;
    std::optional<std::string> scheduleDurationStr;
};

inline bool getChassisSensorNodeFromMetrics(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    std::span<const AddReportArgs::MetricArgs> metrics,
    boost::container::flat_set<std::pair<std::string, std::string>>& matched)
{
    for (const auto& metric : metrics)
    {
        std::optional<IncorrectMetricUri> error =
            getChassisSensorNode(metric.uris, matched);
        if (error)
        {
            messages::propertyValueIncorrect(
                asyncResp->res, error->uri,
                "MetricProperties/" + std::to_string(error->index));
            return false;
        }
    }
    return true;
}

class AddReport
{
  public:
    AddReport(AddReportArgs argsIn, ReportUserArgs userArgsIn,
              const std::shared_ptr<bmcweb::AsyncResp>& asyncRespIn,
              AddReportType typeIn) :
        asyncResp(asyncRespIn), args(std::move(argsIn)),
        userArgs(std::move(userArgsIn)), type(typeIn)
    {}

    ~AddReport()
    {
        boost::asio::post(
            crow::connections::systemBus->get_io_context(),
            std::bind_front(&performAddReport, asyncResp, args, userArgs,
                            std::move(uriToDbus), type));
    }

    static void performAddReport(
        const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
        const AddReportArgs& args, const ReportUserArgs& userArgs,
        const boost::container::flat_map<std::string, std::string>& uriToDbus,
        AddReportType type)
    {
        if (asyncResp->res.result() != boost::beast::http::status::ok)
        {
            return;
        }

        telemetry::ReadingParameters readingParams;
        readingParams.reserve(args.metrics.size());

        for (const auto& metric : args.metrics)
        {
            std::vector<
                std::tuple<sdbusplus::message::object_path, std::string>>
                sensorParams;
            sensorParams.reserve(metric.uris.size());

            for (size_t i = 0; i < metric.uris.size(); i++)
            {
                const std::string& uri = metric.uris[i];
                auto el = uriToDbus.find(uri);
                if (el == uriToDbus.end())
                {
                    BMCWEB_LOG_ERROR(
                        "Failed to find DBus sensor corresponding to URI {}",
                        uri);
                    messages::propertyValueNotInList(
                        asyncResp->res, uri,
                        "MetricProperties/" + std::to_string(i));
                    return;
                }

                const std::string& dbusPath = el->second;
                sensorParams.emplace_back(dbusPath, uri);
            }

            readingParams.emplace_back(
                std::move(sensorParams), metric.collectionFunction,
                metric.collectionTimeScope, metric.collectionDuration);
        }

        dbus::utility::async_method_call(
            asyncResp,
            [asyncResp, id = args.id, userArgs, uriToDbus,
             type](const boost::system::error_code& ec,
                   const sdbusplus::message_t& msg, const std::string&) {
                ErrorVerificator ev(asyncResp->res, ec, msg);
                if (!ev.verifyId(userArgs.id) ||
                    !ev.verifyName(userArgs.name) ||
                    !ev.verifyReportingType(userArgs.reportingTypeStr) ||
                    !ev.verifyAppendLimit(userArgs.appendLimit) ||
                    !ev.verifyReportActions(userArgs.reportActionsStr) ||
                    !ev.verifyRecurrenceInterval(
                        userArgs.scheduleDurationStr) ||
                    !ev.verifyReportUpdates(userArgs.reportUpdatesStr) ||
                    !ev.verifyReadingParameters(userArgs.metrics) ||
                    !ev.verify(userArgs.id))
                {
                    return;
                }
                if (type == AddReportType::create)
                {
                    messages::created(asyncResp->res);
                    asyncResp->res.addHeader(
                        "Location",
                        "/redfish/v1/TelemetryService/MetricReportDefinitions/" +
                            id);
                }
                else
                {
                    messages::success(asyncResp->res);
                }
            },
            telemetry::service, "/xyz/openbmc_project/Telemetry/Reports",
            "xyz.openbmc_project.Telemetry.ReportManager", "AddReport",
            "TelemetryService/" + args.id, args.name, args.reportingType,
            args.reportUpdates, args.appendLimit, args.reportActions,
            args.interval, readingParams, args.metricReportDefinitionEnabled);
    }

    AddReport(const AddReport&) = delete;
    AddReport(AddReport&&) = delete;
    AddReport& operator=(const AddReport&) = delete;
    AddReport& operator=(AddReport&&) = delete;

    void insert(const std::map<std::string, std::string>& el)
    {
        uriToDbus.insert(el.begin(), el.end());
    }
    void setType(AddReportType newType)
    {
        type = newType;
    }

  private:
    std::shared_ptr<bmcweb::AsyncResp> asyncResp;
    AddReportArgs args;
    ReportUserArgs userArgs;
    boost::container::flat_map<std::string, std::string> uriToDbus;
    AddReportType type;
};

inline void retrieveMetricPropertyToDbusPaths(
    boost::container::flat_set<std::pair<std::string, std::string>>
        chassisSensors,
    std::function<void(const std::map<std::string, std::string>& uriToDbus)>
        callback)
{
    for (const auto& [chassis, sensorType] : chassisSensors)
    {
        retrieveUriToDbusMap(
            chassis, sensorType,
            [callback](const boost::beast::http::status status,
                       const std::map<std::string, std::string>& uriToDbus) {
                if (status != boost::beast::http::status::ok)
                {
                    BMCWEB_LOG_ERROR(
                        "Failed to retrieve URI to dbus sensors map with err {}",
                        static_cast<unsigned>(status));

                    callback({});
                    return;
                }
                callback(uriToDbus);
            });
    }
}

class UpdateMetrics
{
  public:
    UpdateMetrics(std::string_view idIn,
                  const std::shared_ptr<bmcweb::AsyncResp>& asyncRespIn,
                  std::span<const nlohmann::json::object_t> redfishMetricsIn) :
        id(idIn), asyncResp(asyncRespIn),
        redfishMetrics(redfishMetricsIn.begin(), redfishMetricsIn.end())
    {}

    ~UpdateMetrics()
    {
        boost::asio::post(
            crow::connections::systemBus->get_io_context(),
            std::bind_front(&setReadingParams, asyncResp, id,
                            std::move(readingParams), readingParamsUris,
                            metricPropertyToDbusPaths, redfishMetrics));
    }

    UpdateMetrics(const UpdateMetrics&) = delete;
    UpdateMetrics(UpdateMetrics&&) = delete;
    UpdateMetrics& operator=(const UpdateMetrics&) = delete;
    UpdateMetrics& operator=(UpdateMetrics&&) = delete;

    std::string id;
    std::map<std::string, std::string> metricPropertyToDbusPaths;

    void insert(const std::map<std::string, std::string>&
                    additionalMetricPropertyToDbusPaths)
    {
        metricPropertyToDbusPaths.insert(
            additionalMetricPropertyToDbusPaths.begin(),
            additionalMetricPropertyToDbusPaths.end());
    }

    void emplace(
        std::span<
            const std::tuple<sdbusplus::message::object_path, std::string>>
            pathAndUri,
        const AddReportArgs::MetricArgs& metricArgs)
    {
        readingParamsUris.emplace_back(metricArgs.uris);
        readingParams.emplace_back(
            std::vector(pathAndUri.begin(), pathAndUri.end()),
            metricArgs.collectionFunction, metricArgs.collectionTimeScope,
            metricArgs.collectionDuration);
    }

    static void setReadingParams(
        const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
        const std::string& reportId, ReadingParameters readingParams,
        const std::vector<std::vector<std::string>>& readingParamsUris,
        const std::map<std::string, std::string>& metricPropertyToDbusPaths,
        const std::vector<nlohmann::json::object_t>& redfishMetrics)
    {
        if (asyncResp->res.result() != boost::beast::http::status::ok)
        {
            return;
        }

        for (size_t index = 0; index < readingParamsUris.size(); ++index)
        {
            std::span<const std::string> newUris = readingParamsUris[index];

            const std::optional<std::vector<
                std::tuple<sdbusplus::message::object_path, std::string>>>
                readingParam = sensorPathToUri(asyncResp, newUris,
                                               metricPropertyToDbusPaths);

            if (!readingParam)
            {
                return;
            }

            for (const std::tuple<sdbusplus::message::object_path, std::string>&
                     value : *readingParam)
            {
                std::get<0>(readingParams[index]).emplace_back(value);
            }
        }

        dbus::utility::async_method_call(
            asyncResp,
            [asyncResp, reportId,
             redfishMetrics](const boost::system::error_code& ec,
                             const sdbusplus::message_t& msg) {
                ErrorVerificator ev(asyncResp->res, ec, msg);
                if (!ev.verifyId(reportId) ||
                    !ev.verifyReadingParameters(redfishMetrics) ||
                    !ev.verify(reportId))
                {
                    return;
                }
            },
            "xyz.openbmc_project.Telemetry", getDbusReportPath(reportId),
            "org.freedesktop.DBus.Properties", "Set",
            "xyz.openbmc_project.Telemetry.Report", "ReadingParameters",
            dbus::utility::DbusVariantType{readingParams});
    }

  private:
    static std::optional<
        std::vector<std::tuple<sdbusplus::message::object_path, std::string>>>
        sensorPathToUri(
            const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
            std::span<const std::string> uris,
            const std::map<std::string, std::string>& metricPropertyToDbusPaths)
    {
        std::vector<std::tuple<sdbusplus::message::object_path, std::string>>
            result;

        for (const std::string& uri : uris)
        {
            auto it = metricPropertyToDbusPaths.find(uri);
            if (it == metricPropertyToDbusPaths.end())
            {
                messages::propertyValueNotInList(asyncResp->res, uri,
                                                 "MetricProperties");
                return {};
            }
            result.emplace_back(it->second, uri);
        }

        return result;
    }

    std::shared_ptr<bmcweb::AsyncResp> asyncResp;
    std::vector<std::vector<std::string>> readingParamsUris;
    ReadingParameters readingParams;
    std::vector<nlohmann::json::object_t> redfishMetrics;
};

inline void setReportEnabled(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp, std::string_view id,
    bool enabled)
{
    dbus::utility::async_method_call(
        asyncResp,
        [asyncResp, id = std::string(id)](const boost::system::error_code& ec,
                                          const sdbusplus::message_t& msg) {
            ErrorVerificator ev(asyncResp->res, ec, msg);
            if (!ev.verifyId(id) || !ev.verify(id))
            {
                return;
            }
            asyncResp->res.result(boost::beast::http::status::no_content);
        },
        "xyz.openbmc_project.Telemetry", getDbusReportPath(id),
        "org.freedesktop.DBus.Properties", "Set",
        "xyz.openbmc_project.Telemetry.Report", "Enabled",
        dbus::utility::DbusVariantType{enabled});
}

inline void setReportTypeAndInterval(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp, std::string_view id,
    const std::optional<std::string>& reportingType,
    std::optional<std::string>& durationStr)
{
    std::string dbusReportingType;
    if (reportingType)
    {
        dbusReportingType = toDbusReportingType(*reportingType);
        if (dbusReportingType.empty())
        {
            messages::propertyValueNotInList(asyncResp->res, *reportingType,
                                             "MetricReportDefinitionType");
            return;
        }
    }

    uint64_t recurrenceInterval = std::numeric_limits<uint64_t>::max();
    if (durationStr)
    {
        std::optional<std::chrono::milliseconds> durationNum =
            time_utils::fromDurationString(*durationStr);
        if (!durationNum || durationNum->count() < 0)
        {
            messages::propertyValueIncorrect(
                asyncResp->res, "RecurrenceInterval", *durationStr);
            return;
        }

        recurrenceInterval = static_cast<uint64_t>(durationNum->count());
    }

    dbus::utility::async_method_call(
        asyncResp,
        [asyncResp, id = std::string(id), reportingType,
         durationStr](const boost::system::error_code& ec,
                      const sdbusplus::message_t& msg) {
            ErrorVerificator ev(asyncResp->res, ec, msg);
            if (!ev.verifyId(id) || !ev.verifyReportingType(reportingType) ||
                !ev.verifyRecurrenceInterval(durationStr) || !ev.verify(id))
            {
                return;
            }
        },
        "xyz.openbmc_project.Telemetry", getDbusReportPath(id),
        "xyz.openbmc_project.Telemetry.Report", "SetReportingProperties",
        dbusReportingType, recurrenceInterval);
}

inline void setReportUpdates(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp, std::string_view id,
    const std::string& reportUpdates)
{
    std::string dbusReportUpdates = toDbusReportUpdates(reportUpdates);
    if (dbusReportUpdates.empty())
    {
        messages::propertyValueNotInList(asyncResp->res,
                                         nlohmann::json(reportUpdates).dump(),
                                         "ReportUpdates");
        return;
    }

    dbus::utility::async_method_call(
        asyncResp,
        [asyncResp, id = std::string(id),
         reportUpdates](const boost::system::error_code& ec,
                        const sdbusplus::message_t& msg) {
            ErrorVerificator ev(asyncResp->res, ec, msg);
            if (!ev.verifyId(id) || !ev.verifyReportUpdates(reportUpdates) ||
                !ev.verify(id))
            {
                return;
            }
        },
        "xyz.openbmc_project.Telemetry", getDbusReportPath(id),
        "org.freedesktop.DBus.Properties", "Set",
        "xyz.openbmc_project.Telemetry.Report", "ReportUpdates",
        dbus::utility::DbusVariantType{dbusReportUpdates});
}

inline void setReportActions(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp, std::string_view id,
    const std::vector<std::string>& reportActions)
{
    std::vector<std::string> dbusReportActions;
    if (!toDbusReportActions(asyncResp->res, reportActions, dbusReportActions))
    {
        return;
    }

    dbus::utility::async_method_call(
        asyncResp,
        [asyncResp, id = std::string(id),
         reportActions](const boost::system::error_code& ec,
                        const sdbusplus::message_t& msg) {
            ErrorVerificator ev(asyncResp->res, ec, msg);
            if (!ev.verifyId(id) || !ev.verifyReportActions(reportActions) ||
                !ev.verify(id))
            {
                return;
            }
        },
        "xyz.openbmc_project.Telemetry", getDbusReportPath(id),
        "org.freedesktop.DBus.Properties", "Set",
        "xyz.openbmc_project.Telemetry.Report", "ReportActions",
        dbus::utility::DbusVariantType{dbusReportActions});
}

inline void setReportMetrics(
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp, std::string_view id,
    std::span<nlohmann::json::object_t> metrics)
{
    // Read only the property used below instead of every report property.
    sdbusplus::asio::getProperty<ReadingParameters>(
        *crow::connections::systemBus, telemetry::service,
        telemetry::getDbusReportPath(id), telemetry::reportInterface,
        "ReadingParameters",
        [asyncResp, id = std::string(id),
         redfishMetrics = std::vector<nlohmann::json::object_t>(
             metrics.begin(),
             metrics.end())](boost::system::error_code ec,
                             const ReadingParameters& readingParams) mutable {
            ErrorVerificator ev(asyncResp->res, ec);
            if (!ev.verify(id))
            {
                return;
            }

            std::shared_ptr<UpdateMetrics> updateMetricsReq =
                std::make_shared<UpdateMetrics>(id, asyncResp, redfishMetrics);

            boost::container::flat_set<std::pair<std::string, std::string>>
                chassisSensors;

            size_t index = 0;
            for (nlohmann::json::object_t& metric : redfishMetrics)
            {
                AddReportArgs::MetricArgs metricArgs;
                std::vector<
                    std::tuple<sdbusplus::message::object_path, std::string>>
                    pathAndUri;

                if (index < readingParams.size())
                {
                    const ReadingParameters::value_type& existing =
                        readingParams[index];

                    if (metric.find("MetricProperties") == metric.end())
                    {
                        pathAndUri = std::get<0>(existing);
                    }
                    metricArgs.collectionFunction = std::get<1>(existing);
                    metricArgs.collectionTimeScope = std::get<2>(existing);
                    metricArgs.collectionDuration = std::get<3>(existing);
                }

                if (!getUserMetric(asyncResp->res, metric, metricArgs))
                {
                    return;
                }

                std::optional<IncorrectMetricUri> error =
                    getChassisSensorNode(metricArgs.uris, chassisSensors);

                if (error)
                {
                    messages::propertyValueIncorrect(
                        asyncResp->res, error->uri,
                        "MetricProperties/" + std::to_string(error->index));
                    return;
                }

                updateMetricsReq->emplace(pathAndUri, metricArgs);
                index++;
            }

            for (const auto& [chassis, sensorType] : chassisSensors)
            {
                retrieveUriToDbusMap(
                    chassis, sensorType,
                    [asyncResp, updateMetricsReq](
                        const boost::beast::http::status status,
                        const std::map<std::string, std::string>& uriToDbus) {
                        if (status != boost::beast::http::status::ok)
                        {
                            BMCWEB_LOG_ERROR(
                                "Failed to retrieve URI to dbus sensors map with err {}",
                                static_cast<unsigned>(status));
                            return;
                        }
                        updateMetricsReq->insert(uriToDbus);
                    });
            }
        });
}

inline void handleMetricReportDefinitionCollectionHead(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    asyncResp->res.addHeader(
        boost::beast::http::field::link,
        "</redfish/v1/JsonSchemas/MetricReportDefinitionCollection/MetricReportDefinitionCollection.json>; rel=describedby");
}

inline void handleMetricReportDefinitionCollectionGet(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    asyncResp->res.addHeader(
        boost::beast::http::field::link,
        "</redfish/v1/JsonSchemas/MetricReportDefinition/MetricReportDefinition.json>; rel=describedby");

    asyncResp->res.jsonValue["@odata.type"] =
        "#MetricReportDefinitionCollection."
        "MetricReportDefinitionCollection";
    asyncResp->res.jsonValue["@odata.id"] =
        "/redfish/v1/TelemetryService/MetricReportDefinitions";
    asyncResp->res.jsonValue["Name"] = "Metric Definition Collection";
    asyncResp->res.jsonValue["Description"] = "Metric Definition Collection";
    constexpr std::array<std::string_view, 1> interfaces{
        telemetry::reportInterface};
    collection_util::getCollectionMembers(
        asyncResp,
        boost::urls::url(
            "/redfish/v1/TelemetryService/MetricReportDefinitions"),
        interfaces, "/xyz/openbmc_project/Telemetry/Reports/TelemetryService");
}

inline void handleReportPatch(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp, std::string_view id)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    if (membersResponsePost(req, asyncResp, (const std::string)id) ==
        membersResponse::postNotAllowed)
    {
        return;
    }

    std::optional<std::string> reportingTypeStr;
    std::optional<std::string> reportUpdatesStr;
    std::optional<bool> metricReportDefinitionEnabled;
    std::optional<std::vector<nlohmann::json::object_t>> metrics;
    std::optional<std::vector<std::string>> reportActionsStr;
    std::optional<std::string> scheduleDurationStr;

    if (!json_util::readJsonPatch(                                         //
            req, asyncResp->res,                                           //
            "Metrics", metrics,                                            //
            "MetricReportDefinitionType", reportingTypeStr,                //
            "ReportUpdates", reportUpdatesStr,                             //
            "ReportActions", reportActionsStr,                             //
            "Schedule/RecurrenceInterval", scheduleDurationStr,            //
            "MetricReportDefinitionEnabled", metricReportDefinitionEnabled //
            ))
    {
        return;
    }

    if (metricReportDefinitionEnabled)
    {
        setReportEnabled(asyncResp, id, *metricReportDefinitionEnabled);
    }

    if (reportUpdatesStr)
    {
        setReportUpdates(asyncResp, id, *reportUpdatesStr);
    }

    if (reportActionsStr)
    {
        setReportActions(asyncResp, id, *reportActionsStr);
    }

    if (reportingTypeStr || scheduleDurationStr)
    {
        setReportTypeAndInterval(asyncResp, id, reportingTypeStr,
                                 scheduleDurationStr);
    }

    if (metrics)
    {
        setReportMetrics(asyncResp, id, *metrics);
    }
}

inline void handleReportPut(App& app, const crow::Request& req,
                            const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                            std::string_view id)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    if (membersResponsePost(req, asyncResp, (const std::string)id) ==
        membersResponse::postNotAllowed)
    {
        return;
    }
    telemetry::AddReportArgs args;
    telemetry::ReportUserArgs userArgs;
    if (!userArgs.getUserParameters(asyncResp->res, req, args))
    {
        return;
    }

    boost::container::flat_set<std::pair<std::string, std::string>>
        chassisSensors;
    if (!telemetry::getChassisSensorNodeFromMetrics(asyncResp, args.metrics,
                                                    chassisSensors))
    {
        return;
    }

    const std::string reportPath = getDbusReportPath(id);

    // Create AddReport upfront so URI resolution and delete run in parallel.
    // The shared_ptr destructor fires performAddReport only after both the
    // delete callback and all retrieveUriToDbusMap callbacks release their
    // references.
    auto addReportReq = std::make_shared<telemetry::AddReport>(
        std::move(args), std::move(userArgs), asyncResp,
        telemetry::AddReportType::replace);

    // Start URI resolution (independent of delete)
    for (const auto& [chassis, sensorType] : chassisSensors)
    {
        retrieveUriToDbusMap(
            chassis, sensorType,
            [asyncResp, addReportReq](
                const boost::beast::http::status status,
                const std::map<std::string, std::string>& uriToDbus) {
                if (status != boost::beast::http::status::ok)
                {
                    BMCWEB_LOG_ERROR(
                        "Failed to retrieve URI to dbus sensors map with err {}",
                        static_cast<unsigned>(status));
                    messages::internalError(asyncResp->res);
                    return;
                }
                addReportReq->insert(uriToDbus);
            });
    }

    // Start delete in parallel with URI resolution

    crow::connections::systemBus->async_method_call(
        [asyncResp, addReportReq,
         reportId = std::string(id)](const boost::system::error_code& ec) {
            if (ec)
            {
                if (ec.value() != EBADR)
                {
                    BMCWEB_LOG_ERROR("respHandler DBus error {}", ec);
                    messages::internalError(asyncResp->res);
                    return;
                }
                BMCWEB_LOG_INFO("Report not found, creating new report: {}",
                                reportId);
                // Delete reports EBADR when absent, so AddReport must create
                // rather than replace the report.
                addReportReq->setType(telemetry::AddReportType::create);
            }
<<<<<<< HEAD
        },
        service, reportPath, "xyz.openbmc_project.Object.Delete", "Delete");
}

inline void handleReportDelete(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp, std::string_view id)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }

    const std::string reportPath = getDbusReportPath(id);

    crow::connections::systemBus->async_method_call(
        [asyncResp,
         reportId = std::string(id)](const boost::system::error_code& ec,
                                     const sdbusplus::message_t& msg) {
            ErrorVerificator ev(asyncResp->res, ec, msg);
            if (!ev.verifyId(reportId) || !ev.verify(reportId))
            {
                return;
            }
            asyncResp->res.result(boost::beast::http::status::no_content);
=======
>>>>>>> c8c063b470058db44a9bd83e55881d8b0b2d15a8
        },
        service, reportPath, "xyz.openbmc_project.Object.Delete", "Delete");
}
} // namespace telemetry

inline void afterRetrieveUriToDbusMap(
    const std::shared_ptr<bmcweb::AsyncResp>& /*asyncResp*/,
    const std::shared_ptr<telemetry::AddReport>& addReportReq,
    const boost::beast::http::status status,
    const std::map<std::string, std::string>& uriToDbus)
{
    if (status != boost::beast::http::status::ok)
    {
        BMCWEB_LOG_ERROR(
            "Failed to retrieve URI to dbus sensors map with err {}",
            static_cast<unsigned>(status));
        return;
    }
    addReportReq->insert(uriToDbus);
}

inline void handleMetricReportDefinitionsPost(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }

    telemetry::AddReportArgs args;
    telemetry::ReportUserArgs userArgs;
    if (!userArgs.getUserParameters(asyncResp->res, req, args))
    {
        return;
    }

    boost::container::flat_set<std::pair<std::string, std::string>>
        chassisSensors;
    if (!telemetry::getChassisSensorNodeFromMetrics(asyncResp, args.metrics,
                                                    chassisSensors))
    {
        return;
    }

    telemetry::AddReportType addReportMode = telemetry::AddReportType::create;

    auto addReportReq = std::make_shared<telemetry::AddReport>(
        std::move(args), std::move(userArgs), asyncResp, addReportMode);
    for (const auto& [chassis, sensorType] : chassisSensors)
    {
        retrieveUriToDbusMap(chassis, sensorType,
                             std::bind_front(afterRetrieveUriToDbusMap,
                                             asyncResp, addReportReq));
    }
}

inline void handleMetricReportHead(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
    const std::string& /*id*/)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    asyncResp->res.addHeader(
        boost::beast::http::field::link,
        "</redfish/v1/JsonSchemas/MetricReport/MetricReport.json>; rel=describedby");
}

inline void handleMetricReportGet(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp, const std::string& id)
{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    if (membersResponsePost(req, asyncResp, id) ==
        membersResponse::postNotAllowed)
    {
        return;
    }
    asyncResp->res.addHeader("Allow", "GET, HEAD, PUT, PATCH, DELETE");
    asyncResp->res.addHeader(
        boost::beast::http::field::link,
        "</redfish/v1/JsonSchemas/MetricReport/MetricReport.json>; rel=describedby");

    dbus::utility::getAllProperties(
        telemetry::service, telemetry::getDbusReportPath(id),
        telemetry::reportInterface,
        [asyncResp, id](const boost::system::error_code& ec,
                        const dbus::utility::DBusPropertiesMap& properties) {
            telemetry::ErrorVerificator ev(asyncResp->res, ec);
            if (!ev.verifyId(id) || !ev.verify(id))
            {
                return;
            }

            telemetry::fillReportDefinition(asyncResp, id, properties);
        });
}

inline void handleMetricReportDelete(
    App& app, const crow::Request& req,
    const std::shared_ptr<bmcweb::AsyncResp>& asyncResp, const std::string& id)

{
    if (!redfish::setUpRedfishRoute(app, req, asyncResp))
    {
        return;
    }
    if (membersResponsePost(req, asyncResp, id) ==
        membersResponse::postNotAllowed)
    {
        return;
    }
    const std::string reportPath = telemetry::getDbusReportPath(id);

    dbus::utility::async_method_call(
        asyncResp,
        [asyncResp, id](const boost::system::error_code& ec) {
            /*
             * boost::system::errc and std::errc are missing value
             * for EBADR error that is defined in Linux.
             */
            if (ec.value() == EBADR)
            {
                messages::resourceNotFound(asyncResp->res,
                                           "MetricReportDefinition", id);
                return;
            }

            if (ec)
            {
                BMCWEB_LOG_ERROR("respHandler DBus error {}", ec);
                messages::internalError(asyncResp->res);
                return;
            }

            asyncResp->res.result(boost::beast::http::status::no_content);
        },
        telemetry::service, reportPath, "xyz.openbmc_project.Object.Delete",
        "Delete");
}

inline void requestRoutesMetricReportDefinitionCollection(App& app)
{
    BMCWEB_ROUTE(app, "/redfish/v1/TelemetryService/MetricReportDefinitions/")
        .privileges(redfish::privileges::headMetricReportDefinitionCollection)
        .methods(boost::beast::http::verb::head)(std::bind_front(
            telemetry::handleMetricReportDefinitionCollectionHead,
            std::ref(app)));

    BMCWEB_ROUTE(app, "/redfish/v1/TelemetryService/MetricReportDefinitions/")
        .privileges(redfish::privileges::getMetricReportDefinitionCollection)
        .methods(boost::beast::http::verb::get)(std::bind_front(
            telemetry::handleMetricReportDefinitionCollectionGet,
            std::ref(app)));

    BMCWEB_ROUTE(app, "/redfish/v1/TelemetryService/MetricReportDefinitions/")
        .privileges(redfish::privileges::postMetricReportDefinitionCollection)
        .methods(boost::beast::http::verb::post)(
            std::bind_front(handleMetricReportDefinitionsPost, std::ref(app)));
}

inline void requestRoutesMetricReportDefinition(App& app)
{
    BMCWEB_ROUTE(app,
                 "/redfish/v1/TelemetryService/MetricReportDefinitions/<str>/")
        .privileges(redfish::privileges::getMetricReportDefinition)
        .methods(boost::beast::http::verb::head)(
            std::bind_front(handleMetricReportHead, std::ref(app)));

    BMCWEB_ROUTE(app,
                 "/redfish/v1/TelemetryService/MetricReportDefinitions/<str>/")
        .privileges(redfish::privileges::getMetricReportDefinition)
        .methods(boost::beast::http::verb::get)(
            std::bind_front(handleMetricReportGet, std::ref(app)));

    BMCWEB_ROUTE(app,
                 "/redfish/v1/TelemetryService/MetricReportDefinitions/<str>/")
        .privileges(redfish::privileges::deleteMetricReportDefinition)
        .methods(boost::beast::http::verb::delete_)(
            std::bind_front(handleMetricReportDelete, std::ref(app)));

    BMCWEB_ROUTE(app,
                 "/redfish/v1/TelemetryService/MetricReportDefinitions/<str>/")
        .privileges(redfish::privileges::patchMetricReportDefinition)
        .methods(boost::beast::http::verb::patch)(
            std::bind_front(telemetry::handleReportPatch, std::ref(app)));

    BMCWEB_ROUTE(app,
                 "/redfish/v1/TelemetryService/MetricReportDefinitions/<str>/")
        .privileges(redfish::privileges::putMetricReportDefinition)
        .methods(boost::beast::http::verb::put)(
            std::bind_front(telemetry::handleReportPut, std::ref(app)));

    BMCWEB_ROUTE(app,
                 "/redfish/v1/TelemetryService/MetricReportDefinitions/<str>/")
        .privileges(redfish::privileges::postMetricReportDefinitionCollection)
        .methods(boost::beast::http::verb::post)(
            [&app](const crow::Request& req,
                   const std::shared_ptr<bmcweb::AsyncResp>& asyncResp,
                   const std::string& id) {
                membersResponse result =
                    membersResponsePost(req, asyncResp, id);
                if (result == membersResponse::postAllowed)
                {
                    handleMetricReportDefinitionsPost(app, req, asyncResp);
                    return;
                }
                else if (result == membersResponse::postNotAllowed)
                {
                    return;
                }
                asyncResp->res.addHeader("Allow",
                                         "GET, HEAD, PUT, PATCH, DELETE");
                messages::operationNotAllowed(asyncResp->res);
            });
}
} // namespace redfish
