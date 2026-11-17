// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors
#include "ssl_key_handler.hpp"

#include "bmcweb_config.h"

#include "forward_unauthorized.hpp"
#include "logging.hpp"
#include "ossl_random.hpp"
#include "persistent_data.hpp"

#include <boost/asio/buffer.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/ssl/verify_mode.hpp>
#include <boost/beast/core/file_base.hpp>
#include <boost/beast/core/file_posix.hpp>
#include <boost/system/error_code.hpp>

extern "C"
{
#include <nghttp2/nghttp2.h>
#include <openssl/bio.h>
#include <openssl/dh.h>
#include <openssl/dsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
}
#include <boost/asio/ssl/context.hpp>
#include <boost/system/error_code.hpp>

#include <array>
#include <bit>
#include <cstddef>
#include <cstdio>
#include <filesystem>
#include <limits>
#include <memory>
#include <optional>
#include <random>
#include <string>
#include <system_error>
#include <utility>

namespace ensuressl
{

// CNSA 2.0: TLS 1.2 ECDSA-only, TLS 1.3 AES-256, PQC hybrid group.
constexpr const char* cnsa20Tls12Ciphers = "ECDHE-ECDSA-AES256-GCM-SHA384";
constexpr const char* cnsa20Tls13Ciphers = "TLS_AES_256_GCM_SHA384";
constexpr const char* cnsa20Groups = "SecP384r1MLKEM1024:P-384";

// OpenSSL returns 1 on success for most API calls.
constexpr const int opensslSuccess = 1;

// X.509 version field value for v3 (value 2 = version 3, zero-indexed).
constexpr const int x509V3Version = 2;

// Session ID context for SSL/TLS session identification
constexpr std::array<unsigned char, 6> sessionIdContext = {
    'b', 'm', 'c', 'w', 'e', 'b'};

// Trust chain related errors.
bool isTrustChainError(int errnum)
{
    return (errnum == X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT) ||
           (errnum == X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN) ||
           (errnum == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY) ||
           (errnum == X509_V_ERR_CERT_UNTRUSTED) ||
           (errnum == X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE);
}

bool validateCertificate(X509* const cert)
{
    // Create an empty X509_STORE structure for certificate validation.
    X509_STORE* x509Store = X509_STORE_new();
    if (x509Store == nullptr)
    {
        BMCWEB_LOG_ERROR("Error occurred during X509_STORE_new call");
        return false;
    }

    // Load Certificate file into the X509 structure.
    X509_STORE_CTX* storeCtx = X509_STORE_CTX_new();
    if (storeCtx == nullptr)
    {
        BMCWEB_LOG_ERROR("Error occurred during X509_STORE_CTX_new call");
        X509_STORE_free(x509Store);
        return false;
    }

    int errCode = X509_STORE_CTX_init(storeCtx, x509Store, cert, nullptr);
    if (errCode != opensslSuccess)
    {
        BMCWEB_LOG_ERROR("Error occurred during X509_STORE_CTX_init call");
        X509_STORE_CTX_free(storeCtx);
        X509_STORE_free(x509Store);
        return false;
    }

    errCode = X509_verify_cert(storeCtx);
    if (errCode == opensslSuccess)
    {
        BMCWEB_LOG_INFO("Certificate verification is success");
        X509_STORE_CTX_free(storeCtx);
        X509_STORE_free(x509Store);
        return true;
    }
    if (errCode == 0)
    {
        errCode = X509_STORE_CTX_get_error(storeCtx);
        X509_STORE_CTX_free(storeCtx);
        X509_STORE_free(x509Store);
        if (isTrustChainError(errCode))
        {
            BMCWEB_LOG_DEBUG("Ignoring Trust Chain error. Reason: {}",
                             X509_verify_cert_error_string(errCode));
            return true;
        }
        BMCWEB_LOG_ERROR("Certificate verification failed. Reason: {}",
                         X509_verify_cert_error_string(errCode));
        return false;
    }

    BMCWEB_LOG_ERROR(
        "Error occurred during X509_verify_cert call. ErrorCode: {}", errCode);
    X509_STORE_CTX_free(storeCtx);
    X509_STORE_free(x509Store);
    return false;
}

std::string verifyOpensslKeyCert(const std::string& filepath)
{
    bool privateKeyValid = false;

    BMCWEB_LOG_INFO("Checking certs in file {}", filepath);
    boost::beast::file_posix file;
    boost::system::error_code ec;
    file.open(filepath.c_str(), boost::beast::file_mode::read, ec);
    if (ec)
    {
        return "";
    }
    bool certValid = false;
    std::string fileContents;
    fileContents.resize(static_cast<size_t>(file.size(ec)), '\0');
    file.read(fileContents.data(), fileContents.size(), ec);
    if (ec)
    {
        BMCWEB_LOG_ERROR("Failed to read file");
        return "";
    }

    BIO* bufio = BIO_new_mem_buf(static_cast<void*>(fileContents.data()),
                                 static_cast<int>(fileContents.size()));
    EVP_PKEY* pkey = PEM_read_bio_PrivateKey(bufio, nullptr, nullptr, nullptr);
    BIO_free(bufio);
    if (pkey != nullptr)
    {
        EVP_PKEY_CTX* pkeyCtx =
            EVP_PKEY_CTX_new_from_pkey(nullptr, pkey, nullptr);

        if (pkeyCtx == nullptr)
        {
            BMCWEB_LOG_ERROR("Unable to allocate pkeyCtx {}", ERR_get_error());
        }
        else if (EVP_PKEY_check(pkeyCtx) == opensslSuccess)
        {
            privateKeyValid = true;
        }
        else
        {
            BMCWEB_LOG_ERROR("Key not valid error number {}", ERR_get_error());
        }
        if (privateKeyValid)
        {
            BIO* bufio2 =
                BIO_new_mem_buf(static_cast<void*>(fileContents.data()),
                                static_cast<int>(fileContents.size()));
            X509* x509 = PEM_read_bio_X509(bufio2, nullptr, nullptr, nullptr);
            BIO_free(bufio2);
            if (x509 == nullptr)
            {
                BMCWEB_LOG_ERROR("error getting x509 cert {}", ERR_get_error());
            }
            else
            {
                certValid = validateCertificate(x509);
                X509_free(x509);
            }
        }

        EVP_PKEY_CTX_free(pkeyCtx);
        EVP_PKEY_free(pkey);
    }
    if (!certValid)
    {
        return "";
    }
    return fileContents;
}

X509* loadCert(const std::string& filePath)
{
    BIO* certFileBio = BIO_new_file(filePath.c_str(), "rb");
    if (certFileBio == nullptr)
    {
        BMCWEB_LOG_ERROR("Error occurred during BIO_new_file call, FILE= {}",
                         filePath);
        return nullptr;
    }

    X509* cert = X509_new();
    if (cert == nullptr)
    {
        BMCWEB_LOG_ERROR("Error occurred during X509_new call, {}",
                         ERR_get_error());
        BIO_free(certFileBio);
        return nullptr;
    }

    if (PEM_read_bio_X509(certFileBio, &cert, nullptr, nullptr) == nullptr)
    {
        BMCWEB_LOG_ERROR(
            "Error occurred during PEM_read_bio_X509 call, FILE= {}", filePath);

        BIO_free(certFileBio);
        X509_free(cert);
        return nullptr;
    }
    BIO_free(certFileBio);
    return cert;
}

int addExt(X509* cert, int nid, const char* value)
{
    X509_EXTENSION* ex = nullptr;
    X509V3_CTX ctx{};
    X509V3_set_ctx(&ctx, cert, cert, nullptr, nullptr, 0);

    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-const-cast)
    ex = X509V3_EXT_conf_nid(nullptr, &ctx, nid, const_cast<char*>(value));
    if (ex == nullptr)
    {
        BMCWEB_LOG_ERROR("Error: In X509V3_EXT_conf_nidn: {}", value);
        return -1;
    }
    X509_add_ext(cert, ex, -1);
    X509_EXTENSION_free(ex);
    return 0;
}

// Writes a certificate to a path, ignoring errors
void writeCertificateToFile(const std::string& filepath,
                            const std::string& certificate)
{
    boost::system::error_code ec;
    boost::beast::file_posix file;
    file.open(filepath.c_str(), boost::beast::file_mode::write, ec);
    if (!ec)
    {
        file.write(certificate.data(), certificate.size(), ec);
        // ignore result
    }
}

X509* constructX509(const std::string& cn, EVP_PKEY* pPrivKey)
{
    X509* x509 = X509_new();
    if (x509 == nullptr)
    {
        return nullptr;
    }

    // get a random number from the RNG for the certificate serial
    // number If this is not random, regenerating certs throws browser
    // errors
    bmcweb::OpenSSLGenerator gen;
    std::uniform_int_distribution<int> dis(1, std::numeric_limits<int>::max());
    int serial = dis(gen);

    ASN1_INTEGER_set(X509_get_serialNumber(x509), serial);

    // not before this moment
    X509_gmtime_adj(X509_get_notBefore(x509), 0);
    // Cert is valid for 10 years
    X509_gmtime_adj(X509_get_notAfter(x509), 60L * 60L * 24L * 365L * 10L);

    // set the public key to the key we just generated
    X509_set_pubkey(x509, pPrivKey);

    // get the subject name
    X509_NAME* name = X509_get_subject_name(x509);

    using x509String = const unsigned char;
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    const auto* country = reinterpret_cast<x509String*>("US");
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    const auto* company = reinterpret_cast<x509String*>("OpenBMC");
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    const auto* cnStr = reinterpret_cast<x509String*>(cn.c_str());

    X509_NAME_add_entry_by_txt(name, "C", MBSTRING_ASC, country, -1, -1, 0);
    X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC, company, -1, -1, 0);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, cnStr, -1, -1, 0);
    // set the CSR options
    X509_set_issuer_name(x509, name);

    X509_set_version(x509, 2);
    addExt(x509, NID_basic_constraints, ("critical,CA:TRUE"));
    addExt(x509, NID_subject_alt_name, ("DNS:" + cn).c_str());
    addExt(x509, NID_subject_key_identifier, ("hash"));
    addExt(x509, NID_authority_key_identifier, ("keyid"));
    addExt(x509, NID_key_usage, ("digitalSignature, keyEncipherment"));
    addExt(x509, NID_ext_key_usage, ("serverAuth"));
    addExt(x509, NID_netscape_comment, (x509Comment));

    // Sign the certificate with our private key
    X509_sign(x509, pPrivKey, EVP_sha256());

    return x509;
}

std::string generateSslCertificate(const std::string& cn)
{
    BMCWEB_LOG_INFO("Generating new keys");

    std::string buffer;
    BMCWEB_LOG_INFO("Generating EC key");
    EVP_PKEY* pPrivKey = createEcKey();
    if (pPrivKey != nullptr)
    {
        BMCWEB_LOG_INFO("Generating x509 Certificates");
        X509* x509 = constructX509(cn, pPrivKey);
        if (x509 != nullptr)
        {
            // get a random number from the RNG for the certificate serial
            // number If this is not random, regenerating certs throws browser
            // errors
            bmcweb::OpenSSLGenerator gen;
            std::uniform_int_distribution<int> dis(
                1, std::numeric_limits<int>::max());
            int serial = dis(gen);

            ASN1_INTEGER_set(X509_get_serialNumber(x509), serial);

            // not before this moment
            X509_gmtime_adj(X509_get_notBefore(x509), 0);
            // Cert is valid for 10 years
            X509_gmtime_adj(X509_get_notAfter(x509),
                            60L * 60L * 24L * 365L * 10L);

            // set the public key to the key we just generated
            X509_set_pubkey(x509, pPrivKey);

            // get the subject name
            X509_NAME* name = X509_get_subject_name(x509);

            using x509String = const unsigned char;
            // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
            x509String* country = reinterpret_cast<x509String*>("US");
            // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
            x509String* company = reinterpret_cast<x509String*>("OpenBMC");
            // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
            x509String* cnStr = reinterpret_cast<x509String*>(cn.c_str());

            X509_NAME_add_entry_by_txt(name, "C", MBSTRING_ASC, country, -1, -1,
                                       0);
            X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC, company, -1, -1,
                                       0);
            X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, cnStr, -1, -1,
                                       0);
            // set the CSR options
            X509_set_issuer_name(x509, name);

            X509_set_version(x509, x509V3Version);
            addExt(x509, NID_basic_constraints, ("critical,CA:TRUE"));
            addExt(x509, NID_subject_alt_name, ("DNS:" + cn).c_str());
            addExt(x509, NID_subject_key_identifier, ("hash"));
            addExt(x509, NID_authority_key_identifier, ("keyid"));
            addExt(x509, NID_key_usage, ("digitalSignature, keyEncipherment"));
            addExt(x509, NID_ext_key_usage, ("serverAuth"));
            addExt(x509, NID_netscape_comment, (x509Comment));

            // Sign the certificate with our private key
            X509_sign(x509, pPrivKey, EVP_sha256());

            BIO* bufio = BIO_new(BIO_s_mem());

            int pkeyRet = PEM_write_bio_PrivateKey(
                bufio, pPrivKey, nullptr, nullptr, 0, nullptr, nullptr);
            if (pkeyRet < opensslSuccess)
            {
                BMCWEB_LOG_ERROR(
                    "Failed to write pkey with code {}.  Ignoring.", pkeyRet);
            }

            char* data = nullptr;
            long int dataLen = BIO_get_mem_data(bufio, &data);
            buffer += std::string_view(data, static_cast<size_t>(dataLen));
            BIO_free(bufio);

            bufio = BIO_new(BIO_s_mem());
            pkeyRet = PEM_write_bio_X509(bufio, x509);
            if (pkeyRet < opensslSuccess)
            {
                BMCWEB_LOG_ERROR(
                    "Failed to write X509 with code {}.  Ignoring.", pkeyRet);
            }
            dataLen = BIO_get_mem_data(bufio, &data);
            buffer += std::string_view(data, static_cast<size_t>(dataLen));

            BIO_free(bufio);
            BMCWEB_LOG_INFO("Cert size is {}", buffer.size());
            X509_free(x509);
        }
    }

    EVP_PKEY_free(pPrivKey);

    return buffer;
}

EVP_PKEY* createEcKey()
{
    EVP_PKEY* pKey = nullptr;

    // Create context for curve parameter generation.
    std::unique_ptr<EVP_PKEY_CTX, decltype(&::EVP_PKEY_CTX_free)> ctx{
        EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr), &::EVP_PKEY_CTX_free};
    if (!ctx)
    {
        return nullptr;
    }

    // Set up curve parameters.
    EVP_PKEY* params = nullptr;
    if ((EVP_PKEY_paramgen_init(ctx.get()) < opensslSuccess) ||
        (EVP_PKEY_CTX_set_ec_param_enc(ctx.get(), OPENSSL_EC_NAMED_CURVE) <
         opensslSuccess) ||
        (EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx.get(), NID_secp384r1) <
         opensslSuccess) ||
        (EVP_PKEY_paramgen(ctx.get(), &params) < opensslSuccess))
    {
        return nullptr;
    }

    // Set up RAII holder for params.
    std::unique_ptr<EVP_PKEY, decltype(&::EVP_PKEY_free)> pparams{
        params, &::EVP_PKEY_free};

    // Set new context for key generation, using curve parameters.
    ctx.reset(EVP_PKEY_CTX_new_from_pkey(nullptr, params, nullptr));
    if (!ctx || (EVP_PKEY_keygen_init(ctx.get()) < opensslSuccess))
    {
        return nullptr;
    }

    // Generate key.
    if (EVP_PKEY_keygen(ctx.get(), &pKey) < opensslSuccess)
    {
        return nullptr;
    }

    return pKey;
}

X509* createRootCACertificate(EVP_PKEY* caPrivateKey)
{
    // Create a certificate structure
    X509* caCertificate = X509_new();
    X509_set_version(caCertificate, x509V3Version);
    // get a random number from the RNG for the certificate serial
    // number If this is not random, regenerating certs throws broswer
    // errors
    bmcweb::OpenSSLGenerator gen;
    std::uniform_int_distribution<int> dis(1, std::numeric_limits<int>::max());
    int serial = dis(gen);

    ASN1_INTEGER_set(X509_get_serialNumber(caCertificate), serial);

    // Set the subject and issuer names for the Certificate
    X509_NAME* name = X509_NAME_new();

    using x509String = const unsigned char;
    x509String* country = reinterpret_cast<x509String*>("US");
    x509String* state = reinterpret_cast<x509String*>("Georgia");
    x509String* location = reinterpret_cast<x509String*>("Norcross");
    x509String* company = reinterpret_cast<x509String*>(
        "American Megatrends International LLC (AMI)");
    x509String* oustr = reinterpret_cast<x509String*>("Service Processors");
    x509String* cnStr = reinterpret_cast<x509String*>("megarac.com");
    x509String* emailaddr = reinterpret_cast<x509String*>("support@ami.com");

    X509_NAME_add_entry_by_txt(name, "C", MBSTRING_ASC, country, -1, -1, 0);
    X509_NAME_add_entry_by_txt(name, "ST", MBSTRING_ASC, state, -1, -1, 0);
    X509_NAME_add_entry_by_txt(name, "L", MBSTRING_ASC, location, -1, -1, 0);
    X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC, company, -1, -1, 0);
    X509_NAME_add_entry_by_txt(name, "OU", MBSTRING_ASC, oustr, -1, -1, 0);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, cnStr, -1, -1, 0);
    X509_NAME_add_entry_by_txt(name, "emailAddress", MBSTRING_ASC, emailaddr,
                               -1, -1, 0);
    // set the CSR options
    X509_set_issuer_name(caCertificate, name);
    X509_set_subject_name(caCertificate, name);
    addExt(caCertificate, NID_basic_constraints, ("critical,CA:TRUE"));
    addExt(caCertificate, NID_key_usage, ("Certificate Sign, CRL Sign"));

    // Set the validity period
    X509_gmtime_adj(X509_get_notBefore(caCertificate), 0);
    X509_gmtime_adj(X509_get_notAfter(caCertificate),
                    315360000L); // (60 seconds * 60 minutes * 24 hours * 365
                                 // days * 10 years)

    // Set the public key in the certificate
    X509_set_pubkey(caCertificate, caPrivateKey);

    // Add extensions: SKI and AKI
    addExt(caCertificate, NID_subject_key_identifier, "hash");
    addExt(caCertificate, NID_authority_key_identifier, "keyid:always");

    // Self-sign the certificate
    X509_sign(caCertificate, caPrivateKey, EVP_sha256());

    std::string rootPemFile = "/tmp/rootCACert.pem";

    std::FILE* pFile = nullptr;
    pFile = std::fopen(rootPemFile.c_str(), "wt");

    if (pFile != nullptr)
    {
        PEM_write_X509(pFile, caCertificate);
        std::fclose(pFile);
        pFile = nullptr;

        std::ifstream file(rootPemFile);

        if (file.is_open())
        {
            std::stringstream buffer;
            buffer << file.rdbuf(); // Read the entire file into the
                                    // stringstream buffer

            std::string fileContents =
                buffer.str(); // Get the content of the buffer as a string
            BMCWEB_LOG_WARNING("fileContents = {}", fileContents);

            constexpr const char* authorityServiceName =
                "xyz.openbmc_project.Certs.Manager.Authority.Truststore";
            constexpr const char* authorityObjectPath =
                "/xyz/openbmc_project/certs/authority/truststore";
            constexpr const char* certInstallInterface =
                "xyz.openbmc_project.Certs.Install";
            constexpr const char* certMethodName = "Install";

            auto bus = sdbusplus::bus::new_default();
            auto method =
                bus.new_method_call(authorityServiceName, authorityObjectPath,
                                    certInstallInterface, certMethodName);
            method.append(rootPemFile);

            try
            {
                auto reply = bus.call(method);
            }
            catch (const std::exception& e)
            {
                BMCWEB_LOG_WARNING("D-Bus Method Call Exception: {}", e.what());
            }

            file.close();
        }
        else
        {
            BMCWEB_LOG_WARNING("Unable to open the file {}", rootPemFile);
        }
    }

    // Clean up
    EVP_PKEY_free(caPrivateKey);
    X509_NAME_free(name);

    return caCertificate;
}

// Function to sign a certificate using the root CA's private key
void signCertificate(X509* certificate, EVP_PKEY* caPrivateKey,
                     X509* caCertificate, const std::string& filepath)
{
    // Set the root CA's subject name as the issuer name
    X509_set_issuer_name(certificate, X509_get_subject_name(caCertificate));

    // Set the validity period
    X509_gmtime_adj(X509_get_notBefore(certificate), 0);
    X509_gmtime_adj(X509_get_notAfter(certificate),
                    315360000L); // (60 seconds * 60 minutes * 24 hours * 365
                                 // days * 10 years)

    // Sign the certificate using the root CA's private key
    X509_sign(certificate, caPrivateKey, EVP_sha256());

    std::FILE* pFile = nullptr;
    pFile = std::fopen(filepath.c_str(), "wt");

    if (pFile != nullptr)
    {
        PEM_write_PrivateKey(pFile, caPrivateKey, nullptr, nullptr, 0, nullptr,
                             nullptr);
        PEM_write_X509(pFile, certificate);
        std::fclose(pFile);
        pFile = nullptr;
    }
}

void generateDynamicSslCertificate(const std::string& filepath)
{
    // Initialize OpenSSL
    OpenSSL_add_all_algorithms();

    // Use EC-384 key instead of RSA 2048 (CNSA 2.0).
    EVP_PKEY* caPrivateKey = createEcKey();
    if (caPrivateKey == nullptr)
    {
        BMCWEB_LOG_ERROR("Failed to generate EC-384 CA key");
        return;
    }

    // Create the Root CA certificate
    X509* rootCACertificate = createRootCACertificate(caPrivateKey);
    if (rootCACertificate == nullptr)
    {
        BMCWEB_LOG_ERROR("Failed to create Root CA certificate");
        return;
    }

    // Create a certificate structure for the TLS certificate
    X509* tlsCertificate = X509_new();
    if (tlsCertificate == nullptr)
    {
        BMCWEB_LOG_ERROR("Failed to allocate TLS certificate");
        X509_free(rootCACertificate);
        return;
    }

    // get a random number from the RNG for the certificate serial
    // number If this is not random, regenerating certs throws broswer
    // errors
    bmcweb::OpenSSLGenerator gen;
    std::uniform_int_distribution<int> dis(1, std::numeric_limits<int>::max());
    int serial = dis(gen);

    ASN1_INTEGER_set(X509_get_serialNumber(tlsCertificate), serial);

    // Set the subject name for the TLS certificate
    X509_NAME* subname = X509_NAME_new();

    using x509String = const unsigned char;
    x509String* subcountry = reinterpret_cast<x509String*>("US");
    x509String* substate = reinterpret_cast<x509String*>("Georgia");
    x509String* sublocation = reinterpret_cast<x509String*>("Duluth");
    x509String* subcompany = reinterpret_cast<x509String*>("AMI");
    x509String* suboustr = reinterpret_cast<x509String*>("MEGARAC");
    x509String* subcnStr = reinterpret_cast<x509String*>("ami.com");
    x509String* subemailaddr = reinterpret_cast<x509String*>("megarac@ami.com");

    X509_NAME_add_entry_by_txt(subname, "C", MBSTRING_ASC, subcountry, -1, -1,
                               0);
    X509_NAME_add_entry_by_txt(subname, "ST", MBSTRING_ASC, substate, -1, -1,
                               0);
    X509_NAME_add_entry_by_txt(subname, "L", MBSTRING_ASC, sublocation, -1, -1,
                               0);
    X509_NAME_add_entry_by_txt(subname, "O", MBSTRING_ASC, subcompany, -1, -1,
                               0);
    X509_NAME_add_entry_by_txt(subname, "OU", MBSTRING_ASC, suboustr, -1, -1,
                               0);
    X509_NAME_add_entry_by_txt(subname, "CN", MBSTRING_ASC, subcnStr, -1, -1,
                               0);
    X509_NAME_add_entry_by_txt(subname, "emailAddress", MBSTRING_ASC,
                               subemailaddr, -1, -1, 0);
    // set the CSR options
    X509_set_subject_name(tlsCertificate, subname);

    X509_set_version(tlsCertificate, x509V3Version);
    addExt(tlsCertificate, NID_basic_constraints, ("CA:FALSE"));
    addExt(tlsCertificate, NID_key_usage,
           ("Digital Signature, Non Repudiation, Key Encipherment"));
    addExt(tlsCertificate, NID_subject_alt_name,
           ("DNS:megarac.com, DNS:169.254.0.17, IP:169.254.0.17"));

    // X509_set_pubkey(tlsCertificate, tlsPrivateKey); // If we generate a
    // separate Private Key for the TLS Certificate, we are getting the
    // error "Threw exception to main: use_private_key_file: asio.ssl error
    // [asio.ssl:92274804]" due to the modulus mismatch"
    X509_set_pubkey(tlsCertificate, caPrivateKey);
    addExt(tlsCertificate, NID_subject_key_identifier, ("hash"));

    // Sign the TLS certificate using the Root CA's private key
    signCertificate(tlsCertificate, caPrivateKey, rootCACertificate, filepath);

    X509_NAME_free(subname);
    X509_free(tlsCertificate);
    X509_free(rootCACertificate);
}

std::string ensureOpensslKeyPresentAndValid(const std::string& filepath)
{
    std::string cert = verifyOpensslKeyCert(filepath);

    if (cert.empty())
    {
        BMCWEB_LOG_WARNING("Error in verifying signature, regenerating");
        generateDynamicSslCertificate(filepath);
        cert = verifyOpensslKeyCert(filepath);
    }
    return cert;
}

std::string ensureCertificate()
{
    namespace fs = std::filesystem;
    // Cleanup older certificate file existing in the system
    fs::path oldcertPath = fs::path("/home/root/server.pem");
    std::error_code ec;
    fs::remove(oldcertPath, ec);
    // Ignore failure to remove;  File might not exist.

    fs::path certPath = "/etc/ssl/certs/https/";
    // if path does not exist create the path so that
    // self signed certificate can be created in the
    // path
    fs::path certFile = certPath / "server.pem";

    if (!fs::exists(certPath, ec))
    {
        fs::create_directories(certPath, ec);
    }
    BMCWEB_LOG_INFO("Building SSL Context file= {}", certFile.string());
    std::string sslPemFile(certFile);
    return ensuressl::ensureOpensslKeyPresentAndValid(sslPemFile);
}

int nextProtoCallback(SSL* /*unused*/, const unsigned char** data,
                      unsigned int* len, void* /*unused*/)
{
    // First byte is the length.
    constexpr std::string_view h2 = "\x02h2";
    *data = std::bit_cast<const unsigned char*>(h2.data());
    *len = static_cast<unsigned int>(h2.size());
    return SSL_TLSEXT_ERR_OK;
}

int alpnSelectProtoCallback(SSL* /*unused*/, const unsigned char** out,
                            unsigned char* outlen, const unsigned char* in,
                            unsigned int inlen, void* /*unused*/)
{
    int rv = nghttp2_select_alpn(out, outlen, in, inlen);
    if (rv == -1)
    {
        return SSL_TLSEXT_ERR_NOACK;
    }

    if (rv == 1)
    {
        BMCWEB_LOG_DEBUG("Selected HTTP2");
    }

    return SSL_TLSEXT_ERR_OK;
}

bool getSslContext(boost::asio::ssl::context& mSslContext,
                   const std::string& sslPemFile)
{
    mSslContext.set_options(
        boost::asio::ssl::context::default_workarounds |
        boost::asio::ssl::context::no_sslv2 |
        boost::asio::ssl::context::no_sslv3 |
        boost::asio::ssl::context::single_dh_use |
        boost::asio::ssl::context::no_tlsv1 |
        boost::asio::ssl::context::no_tlsv1_1);

    BMCWEB_LOG_DEBUG("Using default TrustStore location: {}", trustStorePath);
    mSslContext.add_verify_path(trustStorePath);

    if (!sslPemFile.empty())
    {
        boost::system::error_code ec;
        boost::asio::const_buffer buf(sslPemFile.data(), sslPemFile.size());
        mSslContext.use_certificate_chain(buf, ec);
        if (ec)
        {
            return false;
        }
        mSslContext.use_private_key(buf, boost::asio::ssl::context::pem, ec);
        if (ec)
        {
            BMCWEB_LOG_CRITICAL("Failed to open ssl pkey");
            return false;
        }
    }

    // SecP384r1MLKEM1024 = PQC hybrid KEM (CNSA 2.0).
    // P-521 and X448 removed — not in CNSA 2.0 approved group list.
    if (SSL_CTX_set1_groups_list(mSslContext.native_handle(), cnsa20Groups) !=
        opensslSuccess)
    {
        BMCWEB_LOG_ERROR("Error setting ECDHE group list");
    }

    // Remove ECDHE-RSA — CNSA 2.0 forbids RSA authentication.
    if (SSL_CTX_set_cipher_list(mSslContext.native_handle(),
                                cnsa20Tls12Ciphers) != opensslSuccess)
    {
        BMCWEB_LOG_ERROR("Error setting TLS 1.2 cipher list");
    }

    if (SSL_CTX_set_ciphersuites(mSslContext.native_handle(),
                                 cnsa20Tls13Ciphers) != opensslSuccess)
    {
        BMCWEB_LOG_ERROR("Error setting TLS 1.3 cipher list");
        return false;
    }

    if ((SSL_CTX_set_options(mSslContext.native_handle(),
                             SSL_OP_CIPHER_SERVER_PREFERENCE) &
         SSL_OP_CIPHER_SERVER_PREFERENCE) == 0)
    {
        BMCWEB_LOG_ERROR("Error setting TLS server preference option");
        return false;
    }

    return true;
}

std::shared_ptr<boost::asio::ssl::context> getSslServerContext()
{
    boost::asio::ssl::context sslCtx(boost::asio::ssl::context::tls_server);

    auto certFile = ensureCertificate();
    if (!getSslContext(sslCtx, certFile))
    {
        BMCWEB_LOG_CRITICAL("Couldn't get server context");
        return nullptr;
    }
    const persistent_data::AuthConfigMethods& c =
        persistent_data::SessionStore::getInstance().getAuthMethodsConfig();

    boost::asio::ssl::verify_mode mode = boost::asio::ssl::verify_none;
    if (c.tlsStrict)
    {
        BMCWEB_LOG_DEBUG("Setting verify peer and fail if no peer cert");
        mode |= boost::asio::ssl::verify_peer;
        mode |= boost::asio::ssl::verify_fail_if_no_peer_cert;
    }
    else if (!forward_unauthorized::hasWebuiRoute())
    {
        // This is a HACK
        // If the webui is installed, and TLSSTrict is false, we don't want to
        // force the mtls popup to occur, which would happen if we requested a
        // client cert by setting verify_peer. But, if the webui isn't
        // installed, we'd like clients to be able to optionally log in with
        // MTLS, which won't happen if we don't expose the MTLS client cert
        // request.  So, in this case detect if the webui is installed, and
        // only request peer authentication if it's not present.
        // This will likely need revisited in the future.
        BMCWEB_LOG_DEBUG("Setting verify peer only");
        mode |= boost::asio::ssl::verify_peer;
    }

    boost::system::error_code ec;
    sslCtx.set_verify_mode(mode, ec);
    if (ec)
    {
        BMCWEB_LOG_DEBUG("Failed to set verify mode {}", ec.message());
        return nullptr;
    }

    SSL_CTX_set_options(sslCtx.native_handle(), SSL_OP_NO_RENEGOTIATION);

    if constexpr (BMCWEB_HTTP2)
    {
        SSL_CTX_set_next_protos_advertised_cb(sslCtx.native_handle(),
                                              nextProtoCallback, nullptr);

        SSL_CTX_set_alpn_select_cb(sslCtx.native_handle(),
                                   alpnSelectProtoCallback, nullptr);
    }

    // Enable server-side in memory session caching, so they can be looked up
    // by ID.
    SSL_CTX_set_session_cache_mode(sslCtx.native_handle(), SSL_SESS_CACHE_BOTH);

    // Set session cache size to prevent session ID DoS attack
    SSL_CTX_sess_set_cache_size(sslCtx.native_handle(), 100);

    // Set the Session ID Context
    // OpenSSL REQUIRES this to be set for the server to support session
    // caching. It prevents sessions from one application context (e.g., a
    // different port/app) from being used in another.
    if (SSL_CTX_set_session_id_context(sslCtx.native_handle(),
                                       sessionIdContext.data(),
                                       sessionIdContext.size()) != 1)
    {
        BMCWEB_LOG_ERROR("Error setting session ID context");
        return nullptr;
    }

    return std::make_shared<boost::asio::ssl::context>(std::move(sslCtx));
}

std::optional<boost::asio::ssl::context> getSSLClientContext(
    VerifyCertificate verifyCertificate)
{
    namespace fs = std::filesystem;
    boost::asio::ssl::context sslCtx(boost::asio::ssl::context::tls_client);
    // NOTE, this path is temporary;  In the future it will need to change to
    // be set per subscription.  Do not rely on this.
    fs::path certPath = "/etc/ssl/certs/https/client.pem";
    std::string cert = verifyOpensslKeyCert(certPath);
    if (!getSslContext(sslCtx, cert))
    {
        return std::nullopt;
    }
    // Add a directory containing certificate authority files to be used
    // for performing verification.
    boost::system::error_code ec;
    sslCtx.set_default_verify_paths(ec);
    if (ec)
    {
        BMCWEB_LOG_ERROR("SSL context set_default_verify failed");
        return std::nullopt;
    }
    int mode = boost::asio::ssl::verify_peer;
    if (verifyCertificate == VerifyCertificate::NoVerify)
    {
        mode = boost::asio::ssl::verify_none;
    }

    // Set Verify the remote server's certificate mode
    sslCtx.set_verify_mode(mode, ec);
    if (ec)
    {
        BMCWEB_LOG_ERROR("SSL context set_verify_mode failed");
        return std::nullopt;
    }
    return {std::move(sslCtx)};
}

} // namespace ensuressl
