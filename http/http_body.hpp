// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors
#pragma once

#include "duplicatable_file_handle.hpp"
#include "logging.hpp"
#include "utility.hpp"
#include "zstd_compressor.hpp"
#include "zstd_decompressor.hpp"

#include <fcntl.h>

#include <boost/asio/buffer.hpp>
#include <boost/beast/core/buffer_traits.hpp>
#include <boost/beast/core/buffers_range.hpp>
#include <boost/beast/core/error.hpp>
#include <boost/beast/core/file_base.hpp>
#include <boost/beast/core/file_posix.hpp>
#include <boost/beast/http/message.hpp>
#include <boost/none.hpp>
#include <boost/optional/optional.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace bmcweb
{
struct HttpBody
{
    // Body concept requires specific naming of classes
    // NOLINTBEGIN(readability-identifier-naming)
    class writer;
    class reader;
    class value_type;
    // NOLINTEND(readability-identifier-naming)

    static std::uint64_t size(const value_type& body);
};

enum class EncodingType
{
    Raw,
    Base64,
};

enum class CompressionType
{
    Raw,
    Gzip,
    Zstd,
};

class HttpBody::value_type
{
    DuplicatableFileHandle fileHandle;
    std::optional<size_t> fileSize;
    std::string strBody;
    bool extensionMagicValidationEnabled = false;
    std::string deferredOpenPath;
    std::string expectedExtension;

    //  Normalize extension case so validation remains case-insensitive.
    std::string normalizeExt(std::string_view ext)
    {
        std::string out(ext);
        std::transform(out.begin(), out.end(), out.begin(),
                       [](unsigned char c) {
                           return static_cast<char>(std::tolower(c));
                       });
        return out;
    }

    // Check if binary data starts with a magic byte sequence.
    bool startsWithMagic(std::string_view data, std::string_view magic) const
    {
        return data.size() >= magic.size() &&
               data.substr(0, magic.size()) == magic;
    }

    // Verify content signature matches claimed extension before writing.
    std::optional<bool> validateByMagic(bool finalChunk = false) const
    {
        constexpr size_t isoOffset = 0x8001;
        constexpr std::string_view isoMagic = "CD001";
        constexpr size_t isoNeeded = isoOffset + isoMagic.size();
        constexpr std::string_view nrgV1Magic = "NERO"; // <-- FIX: NRG v1
        constexpr std::string_view nrgV2Magic = "NER5"; // <-- FIX: NRG v2
        constexpr size_t nrgV1FooterSize = 8;
        constexpr size_t nrgV2FooterSize = 12;

        std::string_view data(strBody);

        if (expectedExtension == ".nrg")
        {
            if (data.size() < nrgV1FooterSize)
            {
                return finalChunk ? std::optional<bool>(false) : std::nullopt;
            }
            // Check NRG v2 first: Last 12 bytes = "NER5" + 8-byte offset
            // Example: for a 100-byte file, check "NER5" at bytes 88-91.
            if (data.size() >= nrgV2FooterSize &&
                data.substr(data.size() - nrgV2FooterSize, nrgV2Magic.size()) ==
                    nrgV2Magic)
            {
                return true;
            }
            // Check NRG v1: Last 8 bytes = "NERO" + 4-byte offset
            // Example: for a 100-byte file, check "NERO" at bytes 92-95.
            if (data.substr(data.size() - nrgV1FooterSize, nrgV1Magic.size()) ==
                nrgV1Magic)
            {
                return true;
            }
            return finalChunk ? std::optional<bool>(false) : std::nullopt;
        }

        if (expectedExtension == ".iso")
        {
            if (data.size() < isoNeeded)
            {
                return std::nullopt;
            }
            return std::string_view(data.data() + isoOffset, isoMagic.size()) ==
                   isoMagic;
        }

        if ((expectedExtension == ".img") || (expectedExtension == ".ima"))
        {
            if (data.size() < isoNeeded)
            {
                return std::nullopt;
            }
            if (std::string_view(data.data() + isoOffset, isoMagic.size()) ==
                isoMagic)
            {
                return false; // ISO format detected, not img/ima
            }

            // Check for MBR signature at offset 510 (0x55AA for bootable disk)
            // This helps reject raw MTD/flash dumps that lack disk image
            // structure
            constexpr size_t mbrSigOffset = 510;
            constexpr size_t mbrSigSize = 2;
            if (data.size() >= mbrSigOffset + mbrSigSize)
            {
                uint8_t byte0 = static_cast<uint8_t>(data[mbrSigOffset]);
                uint8_t byte1 = static_cast<uint8_t>(data[mbrSigOffset + 1]);

                // MBR signature should be 0x55AA for valid disk images
                if (byte0 == 0x55 && byte1 == 0xAA)
                {
                    return true; // Valid MBR signature found
                }

                // If we have enough data (512 bytes) but no MBR signature,
                // this likely isn't a valid disk image (e.g., MTD dump)
                if (data.size() >= 512)
                {
                    return false; // Not a valid disk image
                }
            }

            // Not enough data yet to verify MBR signature
            return std::nullopt;
        }

        // Extension does not require magic validation here.
        return std::nullopt;
    }

  public:
    value_type() = default;
    explicit value_type(std::string_view s) : strBody(s) {}
    explicit value_type(EncodingType e) : encodingType(e) {}
    EncodingType encodingType = EncodingType::Raw;
    CompressionType compressionType = CompressionType::Raw;
    CompressionType clientCompressionType = CompressionType::Raw;

    ~value_type() = default;

    explicit value_type(EncodingType enc, CompressionType comp) :
        encodingType(enc), compressionType(comp)
    {}

    value_type(const value_type& other) noexcept = default;
    value_type& operator=(const value_type& other) noexcept = default;
    value_type(value_type&& other) noexcept = default;
    value_type& operator=(value_type&& other) noexcept = default;

    const boost::beast::file_posix& file() const
    {
        return fileHandle.fileHandle;
    }

    boost::beast::file_posix& file()
    {
        return fileHandle.fileHandle;
    }

    std::string& str()
    {
        return strBody;
    }

    const std::string& str() const
    {
        return strBody;
    }

    std::optional<size_t> payloadSize() const
    {
        if (!fileHandle.fileHandle.is_open())
        {
            return strBody.size();
        }
        if (fileSize)
        {
            if (encodingType == EncodingType::Base64)
            {
                return crow::utility::Base64Encoder::encodedSize(*fileSize);
            }
        }
        return fileSize;
    }

    void clear()
    {
        strBody.clear();
        strBody.shrink_to_fit();
        fileHandle.fileHandle = boost::beast::file_posix();
        fileSize = std::nullopt;
        encodingType = EncodingType::Raw;
        extensionMagicValidationEnabled = false;
        deferredOpenPath.clear();
        expectedExtension.clear();
        discardBodyRequested = false;
    }

    // Set by the connection layer once the method is known (GET/HEAD/DELETE).
    // reader::put()/init() re-read this live on every call (rather than
    // caching it once at construction) since the reader may be constructed
    // before afterReadHeaders() runs, but body bytes only start arriving
    // afterward.
    void setDiscardBody(bool discard)
    {
        discardBodyRequested = discard;
    }

    bool discardBodyRequested = false;

    // Store deferred target path and extension for magic validation.
    void configureExtensionMagicValidation(const std::string& path,
                                           std::string_view extension)
    {
        extensionMagicValidationEnabled = true;
        deferredOpenPath = path;
        expectedExtension = normalizeExt(extension);
        strBody.clear();
    }

    // Open file only after validation succeeds, then flush buffered data.
    bool validateAndOpen(boost::system::error_code& ec, bool finalChunk = false)
    {
        ec = {};

        if (!extensionMagicValidationEnabled || fileHandle.fileHandle.is_open())
        {
            ec = {};
            return true;
        }
        auto clearDeferredValidationState = [this]() {
            extensionMagicValidationEnabled = false;
            deferredOpenPath.clear();
            expectedExtension.clear();
            strBody.clear();
            strBody.shrink_to_fit();
        };

        try
        {
            std::optional<bool> state = validateByMagic(finalChunk);
            if (!state.has_value())
            {
                // Not enough bytes buffered yet to make a signature decision.
                return true;
            }

            if (!*state)
            {
                BMCWEB_LOG_WARNING("Binary extension check failed");
                throw std::invalid_argument(
                    "Binary signature does not match file extension");
            }

            open(deferredOpenPath.c_str(), boost::beast::file_mode::write, ec);
            if (ec)
            {
                throw std::runtime_error("Failed to open deferred upload file");
            }

            if (!strBody.empty())
            {
                fileHandle.fileHandle.write(strBody.data(), strBody.size(), ec);
                if (ec)
                {
                    throw std::runtime_error(
                        "Failed to write buffered upload data");
                }
            }
        }
        catch (const std::invalid_argument& e)
        {
            BMCWEB_LOG_WARNING("{}", e.what());
            clearDeferredValidationState();
            ec = boost::system::errc::make_error_code(
                boost::system::errc::invalid_argument);
            return false;
        }
        catch (const std::exception& e)
        {
            BMCWEB_LOG_ERROR("Exception in validateAndOpen: {} (ec={})",
                             e.what(), ec.message());
            clearDeferredValidationState();
            if (!ec)
            {
                ec = boost::system::errc::make_error_code(
                    boost::system::errc::io_error);
            }
            return false;
        }

        clearDeferredValidationState();
        return true;
    }

    // Open file handle and initialize metadata for streaming operations.
    void open(const char* path, boost::beast::file_mode mode,
              boost::system::error_code& ec)
    {
        fileHandle.fileHandle.open(path, mode, ec);
        if (ec)
        {
            return;
        }
        boost::system::error_code ec2;
        uint64_t size = fileHandle.fileHandle.size(ec2);
        if (!ec2)
        {
            BMCWEB_LOG_INFO("File size was {} bytes", size);
            fileSize = static_cast<size_t>(size);
        }
        else
        {
            BMCWEB_LOG_WARNING("Failed to read file size on {}", path);
        }

        int fadvise = posix_fadvise(fileHandle.fileHandle.native_handle(), 0, 0,
                                    POSIX_FADV_SEQUENTIAL);
        if (fadvise != 0)
        {
            BMCWEB_LOG_WARNING("Fasvise returned {} ignoring", fadvise);
        }
        ec = {};
    }

    void setFd(int fd, boost::system::error_code& ec)
    {
        fileHandle.fileHandle.native_handle(fd);

        boost::system::error_code ec2;
        uint64_t size = fileHandle.fileHandle.size(ec2);
        if (!ec2)
        {
            if (size != 0 && size < std::numeric_limits<size_t>::max())
            {
                fileSize = static_cast<size_t>(size);
            }
        }
        ec = {};
    }
};

class HttpBody::writer
{
  public:
    using const_buffers_type = boost::asio::const_buffer;

  private:
    std::string buf;
    crow::utility::Base64Encoder encoder;

    std::optional<ZstdDecompressor> zstdDecompressor;
    std::optional<ZstdCompressor> zstdCompressor;

    value_type& body;
    size_t sent = 0;
    // 64KB This number is arbitrary, and selected to try to optimize for larger
    // files and fewer loops over per-connection reduction in memory usage.
    // Nginx uses 16-32KB here, so we're in the range of what other webservers
    // do.
    constexpr static size_t readBufSize = 1024UL * 64UL;
    std::array<char, readBufSize> fileReadBuf{};

  public:
    template <bool IsRequest, class Fields>
    writer(boost::beast::http::header<IsRequest, Fields>& /*header*/,
           value_type& bodyIn) : body(bodyIn)
    {
        // If zstd compressed and client doesn't support zstd, need to
        // decompress
        if (body.compressionType == CompressionType::Zstd &&
            body.clientCompressionType != CompressionType::Zstd)
        {
            zstdDecompressor.emplace();
        }
        if (body.compressionType == CompressionType::Raw &&
            body.clientCompressionType == CompressionType::Zstd)
        {
            std::optional<size_t> size = body.payloadSize();
            if (size)
            {
                BMCWEB_LOG_DEBUG(
                    "Body is raw, client supports zstd, and paylod is not streaming.  Compressing.");
                zstdCompressor.emplace();
                if (!zstdCompressor->init(*size))
                {
                    BMCWEB_LOG_ERROR("Failed to initialize Zstd Compressor");
                    zstdCompressor = std::nullopt;
                }
            }
        }
    }

    static void init(boost::beast::error_code& ec)
    {
        ec = {};
    }

    boost::optional<std::pair<const_buffers_type, bool>> get(
        boost::beast::error_code& ec)
    {
        return getWithMaxSize(ec, std::numeric_limits<size_t>::max());
    }

    boost::optional<std::pair<const_buffers_type, bool>> getWithMaxSize(
        boost::beast::error_code& ec, size_t maxSize)
    {
        std::pair<const_buffers_type, bool> ret;
        if (!body.file().is_open())
        {
            size_t remain = body.str().size() - sent;
            size_t toReturn = std::min(maxSize, remain);
            ret.first = const_buffers_type(&body.str()[sent], toReturn);

            sent += toReturn;
            ret.second = sent < body.str().size();
        }
        else
        {
            size_t readReq = std::min(fileReadBuf.size(), maxSize);
            BMCWEB_LOG_INFO("Reading {}", readReq);
            boost::system::error_code readEc;
            size_t read = body.file().read(fileReadBuf.data(), readReq, readEc);
            if (readEc)
            {
                if (readEc != boost::system::errc::operation_would_block &&
                    readEc !=
                        boost::system::errc::resource_unavailable_try_again)
                {
                    BMCWEB_LOG_CRITICAL("Failed to read from file {}",
                                        readEc.message());
                    ec = readEc;
                    return boost::none;
                }
            }

            std::string_view chunkView(fileReadBuf.data(), read);
            BMCWEB_LOG_INFO("Read {} bytes from file", read);
            // If the number of bytes read equals the amount requested, we
            // haven't reached EOF yet
            ret.second = read == readReq;
            if (body.encodingType == EncodingType::Base64)
            {
                buf.clear();
                buf.reserve(crow::utility::Base64Encoder::encodedSize(
                    chunkView.size()));
                encoder.encode(chunkView, buf);
                if (!ret.second)
                {
                    encoder.finalize(buf);
                }
                ret.first = const_buffers_type(buf.data(), buf.size());
            }
            else
            {
                ret.first =
                    const_buffers_type(chunkView.data(), chunkView.size());
            }
        }

        if (zstdDecompressor)
        {
            std::optional<const_buffers_type> decompressed =
                zstdDecompressor->decompress(ret.first);
            if (!decompressed)
            {
                return boost::none;
            }
            ret.first = *decompressed;
        }
        if (zstdCompressor)
        {
            BMCWEB_LOG_DEBUG("Compressing body more={}", ret.second);
            std::span<const uint8_t> spanIn(
                static_cast<const uint8_t*>(ret.first.data()),
                ret.first.size());
            std::optional<std::span<const uint8_t>> compressed =
                zstdCompressor->compress(spanIn, ret.second);
            if (!compressed)
            {
                return boost::none;
            }
            ret.first = *compressed;
        }
        BMCWEB_LOG_INFO("Returning {} bytes more={}", ret.first.size(),
                        ret.second);
        return ret;
    }
};

class HttpBody::reader
{
    value_type& value;
    static constexpr std::uint64_t maxStringAllocSize = 128UL * 1024UL * 1024UL;

  public:
    template <bool IsRequest, class Fields>
    reader(boost::beast::http::header<IsRequest, Fields>& /*headers*/,
           value_type& body) : value(body)
    {}

    void init(const boost::optional<std::uint64_t>& contentLength,
              boost::beast::error_code& ec)
    {
        if (value.discardBodyRequested)
        {
            ec = {};
            return;
        }
        if (contentLength)
        {
            if (!value.file().is_open())
            {
                if (*contentLength < maxStringAllocSize)
                {
                    value.str().reserve(static_cast<size_t>(*contentLength));
                }
            }
        }
        ec = {};
    }

    template <class ConstBufferSequence>
    std::size_t put(const ConstBufferSequence& buffers,
                    boost::system::error_code& ec)
    {
        size_t extra = boost::beast::buffer_bytes(buffers);

        // Checked live (not cached at construction) since body bytes only
        // start arriving after afterReadHeaders() has set this flag.
        if (value.discardBodyRequested)
        {
            ec = {};
            return extra;
        }

        if (!value.file().is_open())
        {
            // Reserve space upfront to minimize reallocations
            value.str().reserve(value.str().size() + extra);

            for (const auto b : boost::beast::buffers_range_ref(buffers))
            {
                const char* ptr = static_cast<const char*>(b.data());
                value.str() += std::string_view(ptr, b.size());
            }

            value.validateAndOpen(ec);
            if (ec)
            {
                return 0;
            }
            return extra;
        }

        if (value.file().is_open())
        {
            for (const auto b : boost::beast::buffers_range_ref(buffers))
            {
                // Write directly to the eMMC file
                value.file().write(b.data(), b.size(), ec);
                if (ec)
                {
                    BMCWEB_LOG_ERROR("Failed to write to file: {}",
                                     ec.message());
                    return 0;
                }
            }
        }
        ec = {};
        return extra;
    }

    // Non-static is valid for Beast BodyReader; needed for final-chunk checks.
    void finish(boost::system::error_code& ec)
    {
        // NRG footer validation needs to know that no more chunks will arrive.
        value.validateAndOpen(ec, true);
    }
};

inline std::uint64_t HttpBody::size(const value_type& body)
{
    std::optional<size_t> payloadSize = body.payloadSize();
    return payloadSize.value_or(0U);
}

} // namespace bmcweb
