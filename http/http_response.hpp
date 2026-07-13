// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors
#pragma once
#include "http_body.hpp"
#include "logging.hpp"
#include "str_utility.hpp"
#include "utils/hex_utils.hpp"

#include <fcntl.h>

#include <boost/beast/core/error.hpp>
#include <boost/beast/core/file_base.hpp>
#include <boost/beast/http/field.hpp>
#include <boost/beast/http/fields.hpp>
#include <boost/beast/http/message.hpp>
#include <boost/beast/http/status.hpp>
#include <boost/url/url_view.hpp>
#include <nlohmann/json.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace crow
{

template <typename Adaptor, typename Handler>
class Connection;

namespace http = boost::beast::http;

enum class OpenCode
{
    Success,
    FileDoesNotExist,
    InternalError,
};

namespace sse_socket
{
template <typename Adaptor>
class ConnectionImpl;
} // namespace sse_socket

struct Response
{
    template <typename Adaptor, typename Handler>
    friend class Connection;
    template <typename Adaptor>
    friend class sse_socket::ConnectionImpl;

    http::response<bmcweb::HttpBody> response;

    nlohmann::json jsonValue;
    using fields_type = http::header<false, http::fields>;
    fields_type& fields()
    {
        return response.base();
    }

    const fields_type& fields() const
    {
        return response.base();
    }

    void addHeader(std::string_view key, std::string_view value)
    {
        if (key == "OData-Version")
        {
            fields().set(key, value);
        }
        else
        {
            fields().insert(key, value);
        }
    }

    void addHeader(http::field key, std::string_view value)
    {
        if (to_string(key) == "Content-Type" ||
            to_string(key) == "OData-Version")
        {
            fields().set(key, value);
        }
        else
        {
            fields().insert(key, value);
        }
    }

    void clearHeader(http::field key)
    {
        fields().erase(key);
    }

    Response() = default;
    Response(Response&& res) noexcept :
        response(std::move(res.response)), jsonValue(std::move(res.jsonValue)),
        requestExpectedEtag(std::move(res.requestExpectedEtag)),
        currentOverrideEtag(std::move(res.currentOverrideEtag)),
        completed(res.completed)
    {
        // See note in operator= move handler for why this is needed.
        if (!res.completed)
        {
            completeRequestHandler = std::move(res.completeRequestHandler);
            res.completeRequestHandler = nullptr;
        }
    }

    ~Response() = default;

    Response(const Response&) = delete;
    Response& operator=(const Response& r) = delete;

    Response& operator=(Response&& r) noexcept
    {
        BMCWEB_LOG_DEBUG("Moving response containers; this: {}; other: {}",
                         logPtr(this), logPtr(&r));
        if (this == &r)
        {
            return *this;
        }
        response = std::move(r.response);
        jsonValue = std::move(r.jsonValue);
        requestExpectedEtag = std::move(r.requestExpectedEtag);
        currentOverrideEtag = std::move(r.currentOverrideEtag);

        // Only need to move completion handler if not already completed
        // Note, there are cases where we might move out of a Response object
        // while in a completion handler for that response object.  This check
        // is intended to prevent destructing the functor we are currently
        // executing from in that case.
        if (!r.completed)
        {
            completeRequestHandler = std::move(r.completeRequestHandler);
            r.completeRequestHandler = nullptr;
        }
        else
        {
            completeRequestHandler = nullptr;
        }
        completed = r.completed;
        return *this;
    }

    void result(unsigned v)
    {
        fields().result(v);
    }

    void result(http::status v)
    {
        fields().result(v);
    }

    void copyBody(const Response& res)
    {
        response.body() = res.response.body();
    }

    // Clear only the response body while preserving all headers.
    // Used for HEAD responses per RFC 7231 §4.3.2.
    void clearBody()
    {
        response.body().str().clear();
        jsonValue = nullptr;
    }

    http::status result() const
    {
        return fields().result();
    }

    unsigned resultInt() const
    {
        return fields().result_int();
    }

    std::string_view reason() const
    {
        return fields().reason();
    }

    bool isCompleted() const noexcept
    {
        return completed;
    }

    const std::string* body()
    {
        return &response.body().str();
    }

    std::string_view getHeaderValue(std::string_view key) const
    {
        return fields()[key];
    }

    std::string_view getHeaderValue(boost::beast::http::field key) const
    {
        return fields()[key];
    }

    void keepAlive(bool k)
    {
        response.keep_alive(k);
    }

    bool keepAlive() const
    {
        return response.keep_alive();
    }

    std::optional<uint64_t> size()
    {
        return response.body().payloadSize();
    }

    void preparePayload(const boost::urls::url_view& urlView)
    {
        std::optional<uint64_t> pSize = response.body().payloadSize();

        using http::status;
        using http::status_class;
        using http::to_status_class;
        bool is1XXReturn = to_status_class(result()) ==
                           status_class::informational;
        if (!pSize)
        {
            response.chunked(true);
            return;
        }
        response.content_length(*pSize);

        if ((*pSize > 0) && (is1XXReturn || result() == status::no_content ||
                             result() == status::not_modified))
        {
            BMCWEB_LOG_CRITICAL("{} Response content provided but code was "
                                "no-content or not_modified, which aren't "
                                "allowed to have a body for url : \"{}\"",
                                logPtr(this), urlView.path());
            response.content_length(0);
            return;
        }
    }

    void clear()
    {
        BMCWEB_LOG_DEBUG("{} Clearing response containers", logPtr(this));
        response.clear();
        response.body().clear();

        jsonValue = nullptr;
        completed = false;
        requestExpectedEtag = std::nullopt;
        currentOverrideEtag = std::nullopt;
    }

    void setCurrentOverrideEtag(std::string_view newEtag)
    {
        if (currentOverrideEtag)
        {
            BMCWEB_LOG_WARNING(
                "Response override etag was incorrectly set twice");
        }
        currentOverrideEtag = newEtag;
    }

    std::string getCurrentEtag() const
    {
        // Only set etag if this request succeeded
        if (result() != http::status::ok)
        {
            return "";
        }
        // and the json response isn't empty
        if (jsonValue.empty())
        {
            return "";
        }

        if (currentOverrideEtag)
        {
            return currentOverrideEtag.value();
        }

        size_t hashval = std::hash<nlohmann::json>{}(jsonValue);
        return "\"" + intToHexString(hashval, 8) + "\"";
    }

    void write(std::string&& bodyPart)
    {
        response.body().str() = std::move(bodyPart);
    }

    void addRequiredResponseHeaders()
    {
        // include Link from odata-type
        if (jsonValue.contains("@odata.type"))
        {
            std::string odataType = jsonValue["@odata.type"].get<std::string>();

            // Remove '#' prefix
            if (!odataType.empty() && odataType[0] == '#')
            {
                odataType.erase(0, 1);
            }

            std::vector<std::string> split;
            bmcweb::split(split, odataType, '.');

            std::string link =
                "</redfish/v1/JsonSchemas/" + split[0] + "/" + split[0];

            // append the schema version if available
            if (split.size() > 2)
            {
                link += "." + split[1];
            }

            link += ".json>; rel=describedby";

            // Update the 'Link' header if it exists; otherwise, add a new
            // 'Link' header
            if (fields().find(boost::beast::http::field::link) !=
                fields().end())
            {
                fields().set(boost::beast::http::field::link, link);
            }
            else
            {
                addHeader(boost::beast::http::field::link, link);
            }
        }

        // include Access-Control-Allow-Origin
        if (fields().find(
                boost::beast::http::field::access_control_allow_origin) ==
            fields().end())
        {
            addHeader(boost::beast::http::field::access_control_allow_origin,
                      "*");
        }

        // include OData-Version
        if (fields().find("OData-Version") == fields().end())
        {
            addHeader("OData-Version", "4.0");
        }
    }

    void end()
    {
        // adding required response headers
        addRequiredResponseHeaders();
        if (completed)
        {
            BMCWEB_LOG_ERROR("{} Response was ended twice", logPtr(this));
            return;
        }
        completed = true;
        BMCWEB_LOG_DEBUG("{} calling completion handler", logPtr(this));
        if (completeRequestHandler)
        {
            BMCWEB_LOG_DEBUG("{} completion handler was valid", logPtr(this));
            completeRequestHandler(*this);
        }
    }

    void setCompleteRequestHandler(std::function<void(Response&)>&& handler)
    {
        BMCWEB_LOG_DEBUG("{} setting completion handler", logPtr(this));
        completeRequestHandler = std::move(handler);

        // Now that we have a new completion handler attached, we're no longer
        // complete
        completed = false;
    }

    std::function<void(Response&)> releaseCompleteRequestHandler()
    {
        BMCWEB_LOG_DEBUG("{} releasing completion handler{}", logPtr(this),
                         static_cast<bool>(completeRequestHandler));
        std::function<void(Response&)> ret = completeRequestHandler;
        completeRequestHandler = nullptr;
        completed = true;
        return ret;
    }

    void setResponseEtagAndHandleNotModified()
    {
        // Can only hash if we have content that's valid
        if (jsonValue.empty() || result() != http::status::ok)
        {
            return;
        }
        std::string hexVal = getCurrentEtag();
        clearHeader(http::field::etag);
        addHeader(http::field::etag, hexVal);
        if (requestExpectedEtag && hexVal == *requestExpectedEtag)
        {
            jsonValue = nullptr;
            result(http::status::not_modified);
        }
    }

    std::optional<std::string_view> getExpectedEtag() const
    {
        return requestExpectedEtag;
    }

    void setExpectedEtag(std::string_view etag)
    {
        if (requestExpectedEtag)
        {
            BMCWEB_LOG_WARNING(
                "Request expected etag was incorrectly set twice");
        }
        requestExpectedEtag = etag;
    }

    OpenCode openFile(
        const std::filesystem::path& path,
        bmcweb::EncodingType enc = bmcweb::EncodingType::Raw,
        bmcweb::CompressionType comp = bmcweb::CompressionType::Raw)
    {
        boost::beast::error_code ec;
        response.body().open(path.c_str(), boost::beast::file_mode::read, ec);
        response.body().encodingType = enc;
        response.body().compressionType = comp;
        if (ec)
        {
            BMCWEB_LOG_ERROR("Failed to open file {}, ec={}", path.c_str(),
                             ec.value());
            if (ec.value() == boost::system::errc::no_such_file_or_directory)
            {
                return OpenCode::FileDoesNotExist;
            }
            return OpenCode::InternalError;
        }
        return OpenCode::Success;
    }

    bool openFd(int fd, bmcweb::EncodingType enc = bmcweb::EncodingType::Raw)
    {
        boost::beast::error_code ec;
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg)
        int retval = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
        if (retval == -1)
        {
            BMCWEB_LOG_ERROR("Setting O_NONBLOCK failed");
        }
        response.body().encodingType = enc;
        response.body().setFd(fd, ec);
        if (ec)
        {
            BMCWEB_LOG_ERROR("Failed to set fd");
            return false;
        }
        return true;
    }

  private:
    std::optional<std::string> requestExpectedEtag;
    std::optional<std::string> currentOverrideEtag;
    bool completed = false;
    std::function<void(Response&)> completeRequestHandler;
};
} // namespace crow
