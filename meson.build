project(
    'bmcweb',
    'cpp',
    version: '1.0',
    meson_version: '>=1.3.0',
    default_options: [
        'b_lto_mode=default',
        'b_lto_threads=0',
        'b_lto=true',
        'b_ndebug=if-release',
        'buildtype=debugoptimized',
        'cpp_rtti=false',
        'cpp_std=c++23',
        'warning_level=3',
        'werror=true',
    ],
)

# Project related links

project_pretty_name = 'bmcweb'
project_url = 'https://github.com/openbmc/' + project_pretty_name
project_issues_url = project_url + '/issues/new'
summary('Issues', project_issues_url, section: 'Report Issues')

# Validate the c++ Standard

if get_option('cpp_std') != 'c++23'
    error('This project requires c++23 support')
endif

# Get compiler and default build type

cxx = meson.get_compiler('cpp')
build = get_option('buildtype')
optimization = get_option('optimization')
summary('Build Type', build, section: 'Build Info')
summary('Optimization', optimization, section: 'Build Info')

# remove debug information for minsize buildtype
if (get_option('buildtype') == 'minsize')
    add_project_arguments(
        ['-fdata-sections', '-ffunction-sections'],
        language: 'cpp',
    )
    add_project_arguments('-DNDEBUG', language: 'cpp')
endif

if (get_option('dns-resolver') == 'systemd-dbus')
    add_project_arguments('-DBMCWEB_DBUS_DNS_RESOLVER', language: 'cpp')
endif

# Disable lto when compiling with no optimization
if (get_option('optimization') == '0')
    add_project_arguments('-fno-lto', language: 'cpp')
    message('Disabling lto & its supported features as optimization is disabled')
endif

# Include Directories
<<<<<<< HEAD

incdir = include_directories(
    'include',
    'redfish-core/include',
    'redfish-core/lib',
    'http',
)
incdir_cli = include_directories(
  'http',
  'include'
)

if (get_option('tests').allowed())
    summary('unittest', 'NA', section: 'Features')
    add_project_arguments('-Wno-unused-variable', language: 'cpp')
endif
=======
incdir = [
    include_directories(
        'include',
        'redfish-core/include',
        'redfish-core/lib',
        'http',
    ),
]
>>>>>>> c8c063b470058db44a9bd83e55881d8b0b2d15a8

# Add compiler arguments
boost_flags = ['-Wno-pedantic']
if (cxx.get_id() == 'clang')
    if (cxx.version().version_compare('<17.0'))
        error('This project requires clang-17 or higher')
    endif
    add_project_arguments(
        '-Weverything',
        '-Wformat=2',
        # https://github.com/llvm/llvm-project/issues/101614
        '-fno-builtin-std-forward_like',
        '-Wno-c++20-extensions',
        '-Wno-c++26-extensions',
        '-Wno-c++98-compat',
        '-Wno-c++98-compat-pedantic',
        '-Wno-covered-switch-default',
        '-Wno-disabled-macro-expansion',
        '-Wno-documentation',
        '-Wno-documentation-unknown-command',
        '-Wno-exit-time-destructors',
        '-Wno-global-constructors',
        '-Wno-newline-eof',
        '-Wno-padded',
        '-Wno-shadow',
        '-Wno-switch-enum',
        '-Wno-unneeded-internal-declaration',
        '-Wno-unsafe-buffer-usage-in-container',
        '-Wno-unsafe-buffer-usage-in-libc-call',
        '-Wno-unused-macros',
        '-Wno-used-but-marked-unused',
        '-Wno-weak-vtables',
        language: 'cpp',
    )
    if (cxx.version().version_compare('>=21.0'))
        # TODO(Ed) These warnings look valid and need cleaned up.
        add_project_arguments(
            '-Wno-unique-object-duplication',
            '-Wno-nrvo',
            language: 'cpp',
        )
    endif

    boost_flags += ['-Wno-strict-prototypes', '-Wno-unused-but-set-variable']
endif
add_project_arguments('-Wno-error=deprecated-declarations', language: 'cpp')

if (cxx.get_id() == 'gcc')
    if (cxx.version().version_compare('<13.0'))
        error('This project requires gcc-13 or higher')
    endif

    add_project_arguments(
        '-Wformat=2',
        '-Wcast-align',
        '-Wconversion',
        '-Woverloaded-virtual',
        '-Wsign-conversion',
        '-Wunused',
        '-Wduplicated-cond',
        '-Wduplicated-branches',
        '-Wlogical-op',
        '-Wnull-dereference',
        '-Wunused-parameter',
        '-Wdouble-promotion',
        '-Wno-psabi',
        '-Wno-attributes',
        language: 'cpp',
    )
endif

if (get_option('buildtype') != 'plain')
    if (get_option('b_lto') == true and get_option('optimization') != '0')
# Reduce the binary size by removing unnecessary
        # dynamic symbol table entries

        add_project_arguments(
            [
                '-fno-fat-lto-objects',
                '-fvisibility=hidden',
                '-fvisibility-inlines-hidden',
            ],
            language: 'cpp',
        )

        if cxx.has_link_argument('-Wl,--exclude-libs,ALL')
            add_project_link_arguments('-Wl,--exclude-libs,ALL', language: 'cpp')
        endif
    endif
endif
# Set Compiler Security flags

security_flags = [
    '-fstack-protector-strong',
    '-fPIE',
    '-fPIC',
    '-D_FORTIFY_SOURCE=2',
    '-Wformat',
    '-Wformat-security',
]

## Add security flags for builds of type 'release','debugoptimized' and 'minsize'
plain = get_option('buildtype') == 'plain'
debug = get_option('buildtype').startswith('debug')
if not (plain or debug)
    add_project_arguments(security_flags, language: 'cpp')
endif

# Boost dependency configuration

add_project_arguments(
    [
        '-DBOOST_ALL_NO_LIB',
        '-DBOOST_ALLOW_DEPRECATED_HEADERS',
        '-DBOOST_ASIO_DISABLE_THREADS',
        '-DBOOST_ASIO_NO_DEPRECATED',
        '-DBOOST_ASIO_SEPARATE_COMPILATION',
        '-DBOOST_BEAST_SEPARATE_COMPILATION',
        '-DBOOST_DLL_USE_STD_FS',
        '-DBOOST_URL_DYN_LINK',
        '-DBOOST_EXCEPTION_DISABLE',
        '-DBOOST_NO_EXCEPTIONS',
        '-DBOOST_URL_NO_SOURCE_LOCATION',
        '-DBOOST_SPIRIT_X3_NO_RTTI',
        '-DJSON_NOEXCEPTION',
        '-DJSON_NO_IO',
        '-DJSON_USE_IMPLICIT_CONVERSIONS=0',
        '-DOPENSSL_NO_FILENAMES',
        '-DSDBUSPLUS_DISABLE_BOOST_COROUTINES',
    ],
    language: 'cpp',
)

# Find the dependency modules, if not found use meson wrap to get them
# automatically during the configure step
bmcweb_dependencies = [
    cxx.find_library('pam'),
    cxx.find_library('atomic'),
]

<<<<<<< HEAD
pam = cxx.find_library('pam', required: true)
atomic = cxx.find_library('atomic', required: true)
=======
>>>>>>> c8c063b470058db44a9bd83e55881d8b0b2d15a8
if (get_option('tests').enabled())
    add_project_arguments('-Wno-error=unused-parameter', language: 'cpp')
    add_project_arguments('-Wno-error=sign-conversion', language: 'cpp')
    sdbusplus = subproject(
        'sdbusplus',
        default_options: [
            'warning_level=0',
            'werror=false',
            'cpp_rtti=true',
        ],
    ).get_variable('sdbusplus_dep')
    meson.override_dependency('sdbusplus', sdbusplus)
    phosphor_dbus_interfaces_dep = subproject(
        'phosphor-dbus-interfaces',
<<<<<<< HEAD
        required: true,
        default_options: [
            'warning_level=0',
            'werror=false',
            'cpp_rtti=true',
        ],
    ).get_variable('phosphor_dbus_interfaces_dep')
    phosphor_logging_dep = subproject(
        'phosphor-logging',
    ).get_variable('phosphor_logging_dep')
    snmp_proj = subproject(
        'phosphor-snmp',
        required: true,
        default_options: [
            'warning_level=0',
            'werror=false',
            'tests=disabled',
            'cpp_rtti=true',
        ],
    )
    snmp = snmp_proj.get_variable('phosphor_snmp_dep')
    snmp = snmp.as_system('system')
else
    snmp = cxx.find_library('snmp', required: true)
endif
bmcweb_dependencies += [pam, atomic, snmp]

openssl = dependency('openssl', required: false, version: '>=3.0.0')
if not openssl.found() or get_option('b_sanitize') != 'none'
    openssl_proj = subproject(
        'openssl',
=======
>>>>>>> c8c063b470058db44a9bd83e55881d8b0b2d15a8
        required: true,
        default_options: [
            'warning_level=0',
            'werror=false',
            'cpp_rtti=true',
        ],
    ).get_variable('phosphor_dbus_interfaces_dep')
    phosphor_logging_dep = subproject(
        'phosphor-logging',
    ).get_variable('phosphor_logging_dep')
    snmp_proj = subproject(
        'phosphor-snmp',
        required: true,
        default_options: [
            'warning_level=0',
            'werror=false',
            'tests=disabled',
            'cpp_rtti=true',
        ],
    )
    snmp = snmp_proj.get_variable('phosphor_snmp_dep')
    snmp = snmp.as_system('system')
else
    snmp = cxx.find_library('snmp')
endif
bmcweb_dependencies += snmp

openssl = dependency(
    'openssl',
    version: '>=3.0.0',
    include_type: 'system',
    default_options: ['warning_level=0', 'werror=false'],
)
bmcweb_dependencies += openssl

zstd = dependency('libzstd', required: get_option('http-zstd').allowed())
if zstd.found()
    add_project_arguments('-DHAVE_ZSTD', language: 'cpp')
    bmcweb_dependencies += zstd
endif

nghttp2 = dependency('libnghttp2', version: '>=1.63.0', required: false)
if not nghttp2.found()
    cmake = import('cmake')
    opt_var = cmake.subproject_options()
    opt_var.add_cmake_defines(
        {
            'ENABLE_LIB_ONLY': true,
            'BUILD_STATIC_LIBS': true,
        },
    )
    nghttp2_ex = cmake.subproject('nghttp2', options: opt_var)
    nghttp2 = nghttp2_ex.dependency('nghttp2_static')
endif
bmcweb_dependencies += nghttp2

<<<<<<< HEAD

if not (get_option('tests').enabled())
  sdbusplus = dependency('sdbusplus', required: false, include_type: 'system')
  if not sdbusplus.found()
      sdbusplus_proj = subproject('sdbusplus', required: true)
      sdbusplus = sdbusplus_proj.get_variable('sdbusplus_dep')
      sdbusplus = sdbusplus.as_system('system')
  endif
endif 

=======
if not get_option('tests').enabled()
    sdbusplus = dependency('sdbusplus', required: false, include_type: 'system')
    if not sdbusplus.found()
        sdbusplus_proj = subproject('sdbusplus', required: true)
        sdbusplus = sdbusplus_proj.get_variable('sdbusplus_dep')
        sdbusplus = sdbusplus.as_system('system')
    endif
endif
>>>>>>> c8c063b470058db44a9bd83e55881d8b0b2d15a8
bmcweb_dependencies += sdbusplus

cli11 = dependency('CLI11', include_type: 'system')
bmcweb_dependencies += cli11

tinyxml = dependency(
    'tinyxml2',
    include_type: 'system',
    version: '>=9.0.0',
    default_options: ['tests=false'],
)
bmcweb_dependencies += tinyxml

systemd = dependency('systemd')
libsystemd = dependency('libsystemd')
add_project_arguments(
    '-DLIBSYSTEMD_VERSION=' + libsystemd.version(),
    language: 'cpp',
)

zlib = dependency('zlib')
bmcweb_dependencies += [libsystemd, zlib]

nlohmann_json_dep = dependency(
    'nlohmann_json',
    version: '>=3.11.3',
    include_type: 'system',
)
bmcweb_dependencies += nlohmann_json_dep

boost = dependency(
    'boost',
    modules: ['url', 'process'],
    version: '>=1.88.0',
    static: true,
    required: false,
    include_type: 'system',
)

<<<<<<< HEAD
# Boost version is 1.86 or higher to include the 'process' module
if boost.version().version_compare('>=1.86.0')
    boost = dependency(
        'boost',
        modules: ['url', 'process'],
        version: '>=1.86.0',
        required: false,
        include_type: 'system',
    )
endif

=======
>>>>>>> c8c063b470058db44a9bd83e55881d8b0b2d15a8
if boost.found() and not get_option('tests').enabled()
    bmcweb_dependencies += [boost]
else
    cmake = import('cmake')
    opt = cmake.subproject_options()
    boost_libs = [
        'asio',
        'beast',
        'circular_buffer',
        'callable_traits',
        'headers',
        'process',
        'type_index',
        'url',
        'uuid',
        'spirit',
    ]
    opt.add_cmake_defines(
        {
            'CMAKE_CXX_FLAGS': '-Wno-pedantic',
            'BOOST_INCLUDE_LIBRARIES': ';'.join(boost_libs),
            'BUILD_SHARED_LIBS': 'OFF',
            'BOOST_PROCESS_USE_STD_FS': 'ON',
        },
    )

    boost = cmake.subproject('boost', required: true, options: opt)
     foreach boost_lib : boost_libs
        boost_lib_instance = boost.dependency('boost_' + boost_lib).as_system()
        bmcweb_dependencies += [boost_lib_instance]
    endforeach
endif

systemd_system_unit_dir = systemd.get_variable('systemd_system_unit_dir')

bindir = get_option('prefix') + '/' + get_option('bindir')

summary(
    {
        'prefix': get_option('prefix'),
        'bindir': bindir,
        'systemd unit directory': systemd_system_unit_dir,
    },
    section: 'Directories',
)

subdir('static')
subdir('redfish-core')

# Config subdirectory
subdir('config')
bmcweb_dependencies += conf_h_dep

test_sources = []
subdir('features')

# Source files
fs = import('fs')

srcfiles_bmcweb = files(
    'http/mutual_tls.cpp',
    'http/routing/sserule.cpp',
    'http/routing/websocketrule.cpp',
    'http/zstd_compressor.cpp',
    'http/zstd_decompressor.cpp',
    'redfish-core/src/dbus_log_watcher.cpp',
    'redfish-core/src/error_message_utils.cpp',
    'redfish-core/src/error_messages.cpp',
    'redfish-core/src/event_log.cpp',
    'redfish-core/src/filesystem_log_watcher.cpp',
    'redfish-core/src/filter_expr_executor.cpp',
    'redfish-core/src/filter_expr_printer.cpp',
    'redfish-core/src/heartbeat_messages.cpp',
    'redfish-core/src/journal_read_state.cpp',
    'redfish-core/src/redfish.cpp',
    'redfish-core/src/registries.cpp',
    'redfish-core/src/resource_messages.cpp',
    'redfish-core/src/subscription.cpp',
    'redfish-core/src/task_messages.cpp',
    'redfish-core/src/update_messages.cpp',
    'redfish-core/src/utils/dbus_utils.cpp',
    'redfish-core/src/utils/json_utils.cpp',
    'redfish-core/src/utils/time_utils.cpp',
    'src/boost_asio.cpp',
    'src/boost_asio_ssl.cpp',
    'src/boost_beast.cpp',
    'src/dbus_singleton.cpp',
    'src/dbus_utility.cpp',
    'src/json_html_serializer.cpp',
    'src/ossl_random.cpp',
    'src/ssl_key_handler.cpp',
    'src/webserver_cli.cpp',
    'src/webserver_run.cpp',
)

grep_prog = find_program('grep', required: false)
if grep_prog.found()
    onetree_sources = {
        'ONETREE_NIC': ['ext/src/nic.cpp'],
        'ONETREE_RTP': ['ext/src/rep.cpp', 'ext/include/ami_errors.cpp'],
        'ONETREE_BRCMRAID': ['ext/lib/brcm/raid_brcm.cpp'],
        'ONETREE_BRCMRAID8': ['ext/lib/brcm/raid_brcm.cpp'],
        'ONETREE_ACD': ['ext/lib/acd/acd_errors.cpp'],
        'ONETREE_RM': ['ext/src/rm.cpp'],
        'ONETREE_PSM': ['ext/src/psm.cpp'],
<<<<<<< HEAD
=======
        'ONETREE_FABRIC': ['ext/src/fabrics.cpp'],
>>>>>>> c8c063b470058db44a9bd83e55881d8b0b2d15a8
        'ONETREE_NVIDIASIPACK': ['ext/cper/src/cper.cpp', 'ext/src/reset.cpp', 'ext/src/erot_dump.cpp', 'ext/src/auxreset.cpp', 'ext/src/dot.cpp', 'ext/src/spdm.cpp', 'ext/src/sbmr.cpp', 'ext/src/nvidia_header.cpp'],
        'ONETREE_GPGPU': ['ext/src/gpgpu.cpp'],
        'ONETREE_ARM_SBMR': ['ext/src/arm_redfish.cpp'],
        'ONETREE_RPC': ['ext/src/rackpowercontroller.cpp'],
        'ONETREE_CXL_MGMT': ['ext/src/cxl.cpp'],
    }

    foreach define, sources : onetree_sources
        if run_command(grep_prog, '-q', '^#define ' + define + ' true', join_paths(meson.project_build_root(), 'config', 'bmcweb_config.h')).returncode() == 0
            srcfiles_bmcweb += sources
        endif
    endforeach
endif

if get_option('ami-thermalequipment').enabled()
    srcfiles_bmcweb += files(
      'ext/src/thermal_equipment.cpp',
      #'ext/include/ami_errors.cpp',
    )
endif

if get_option('ami-controls').enabled()
    srcfiles_bmcweb += files(
      'ext/src/controls/controls.cpp',
    )
endif

bmcweblib = static_library(
    'bmcweblib',
    srcfiles_bmcweb,
    include_directories: incdir,
    dependencies: bmcweb_dependencies,
)

# Generate the bmcweb daemon
executable(
    'bmcweb',
    'src/webserver_main.cpp',
    include_directories: incdir,
    dependencies: bmcweb_dependencies,
    link_with: bmcweblib,
    link_args: '-Wl,--gc-sections',
    install: true,
    install_dir: bindir,
)

<<<<<<< HEAD
srcfiles_unittest = files(
    'test/http/crow_getroutes_test.cpp',
    'test/http/http2_connection_test.cpp',
    'test/http/http_body_test.cpp',
    'test/http/http_connection_test.cpp',
    'test/http/http_response_test.cpp',
    'test/http/mutual_tls.cpp',
    'test/http/mutual_tls_meta.cpp',
    'test/http/parsing_test.cpp',
    'test/http/router_test.cpp',
    'test/http/server_sent_event_test.cpp',
    'test/http/utility_test.cpp',
    'test/http/verb_test.cpp',
    'test/include/async_resolve_test.cpp',
    'test/include/credential_pipe_test.cpp',
    'test/include/dbus_utility_test.cpp',
    'test/include/google/google_service_root_test.cpp',
    'test/include/http_utility_test.cpp',
    'test/include/human_sort_test.cpp',
    'test/include/ibm/configfile_test.cpp',
    'test/include/json_html_serializer.cpp',
    'test/include/multipart_test.cpp',
    'test/include/openbmc_dbus_rest_test.cpp',
    'test/include/ossl_random.cpp',
    'test/include/ssl_key_handler_test.cpp',
    'test/include/str_utility_test.cpp',
    'test/redfish-core/include/dbus_log_watcher_test.cpp',
    'test/redfish-core/include/event_log_test.cpp',
    'test/redfish-core/include/event_matches_filter_test.cpp',
    'test/redfish-core/include/privileges_test.cpp',
    'test/redfish-core/include/filter_expr_executor_test.cpp',
    'test/redfish-core/include/filter_expr_parser_test.cpp',
    'test/redfish-core/include/redfish_aggregator_test.cpp',
    'test/redfish-core/include/registries_test.cpp',
    'test/redfish-core/include/submit_test_event_test.cpp',
    'test/redfish-core/include/utils/dbus_utils.cpp',
    'test/redfish-core/include/utils/hex_utils_test.cpp',
    'test/redfish-core/include/utils/ip_utils_test.cpp',
    'test/redfish-core/include/utils/json_utils_test.cpp',
    'test/redfish-core/include/redfish_test.cpp',
    'test/redfish-core/include/utils/query_param_test.cpp',
    'test/redfish-core/include/utils/sensor_utils_test.cpp',
    'test/redfish-core/include/utils/stl_utils_test.cpp',
    'test/redfish-core/include/utils/time_utils_test.cpp',
    'test/redfish-core/lib/chassis_test.cpp',
    'test/redfish-core/lib/manager_diagnostic_data_test.cpp',
    'test/redfish-core/lib/power_subsystem_test.cpp',
    'test/redfish-core/lib/service_root_test.cpp',
    'test/redfish-core/lib/thermal_subsystem_test.cpp',
    'test/redfish-core/lib/update_service_test.cpp',
)

if (get_option('tests').allowed())
     gtest = dependency(
        'gtest_main',
        main: true,
        version: '>=1.15.0',
        required: true,
    )
    gmock = dependency('gmock', required: true)
    gtestlib = static_library('gtestlib', dependencies: [gtest, gmock])
    gtestdep = declare_dependency(
        link_with: gtestlib,
        dependencies: [
            gtest.partial_dependency(includes: true),
            gmock.partial_dependency(includes: true),
        ],
    )
# generate the test executable
    foreach test_src : srcfiles_unittest
        test_bin = executable(
            fs.stem(test_src),
            srcfiles_bmcweb + test_src,
            link_with: bmcweblib,
            include_directories: incdir,
            install_dir: bindir,
            dependencies: bmcweb_dependencies + [gtestdep],
        )
        test(fs.stem(test_src), test_bin, protocol: 'gtest')
    endforeach

    # boot_order_config_test is built separately so that it links only
    # against bmcweblib (which already contains all non-inline systems.hpp
    # symbols compiled from redfish.cpp).  Including srcfiles_bmcweb here
    # would recompile redfish.cpp alongside the test TU and cause multiple
    # definition linker errors for the non-inline functions in systems.hpp.
    boot_order_test_bin = executable(
        'boot_order_config_test',
        'test/BootOrderConfig/boot_order_config_test.cpp',
        link_with: bmcweblib,
        include_directories: incdir,
        install_dir: bindir,
        dependencies: bmcweb_dependencies + [gtestdep],
    )
    test('boot_order_config_test', boot_order_test_bin, protocol: 'gtest')

    # system_test links only against bmcweblib to avoid ODR violations from
    # non-inline functions in systems.hpp being defined in both redfish.cpp
    # (already compiled into bmcweblib) and the test TU.
    system_test_bin = executable(
        'system_test',
        'test/redfish-core/lib/system_test.cpp',
        link_with: bmcweblib,
        include_directories: incdir,
        install_dir: bindir,
        dependencies: bmcweb_dependencies + [gtestdep],
    )
    test('system_test', system_test_bin, protocol: 'gtest')

    # log_services_dump_test and metadata_test link only against bmcweblib to
    # avoid ODR violations from non-inline functions in log_services.hpp,
    # event_service.hpp, and metadata.hpp being defined in both redfish.cpp
    # (already compiled into bmcweblib) and the test TU.
    log_services_dump_test_bin = executable(
        'log_services_dump_test',
        'test/redfish-core/lib/log_services_dump_test.cpp',
        link_with: bmcweblib,
        include_directories: incdir,
        install_dir: bindir,
        dependencies: bmcweb_dependencies + [gtestdep],
    )
    test('log_services_dump_test', log_services_dump_test_bin, protocol: 'gtest')

    metadata_test_bin = executable(
        'metadata_test',
        'test/redfish-core/lib/metadata_test.cpp',
        link_with: bmcweblib,
        include_directories: incdir,
        install_dir: bindir,
        dependencies: bmcweb_dependencies + [gtestdep],
    )
    test('metadata_test', metadata_test_bin, protocol: 'gtest')
    
    # Build separately to avoid compiling redfish.cpp and the postcode header
    # definitions into the same executable twice.
    systems_logservices_postcode_test_bin = executable(
        'systems_logservices_postcode',
        'test/redfish-core/lib/systems_logservices_postcode.cpp',
        link_with: bmcweblib,
        include_directories: incdir,
        install_dir: bindir,
        dependencies: bmcweb_dependencies + [gtestdep],
    )

    test(
        'systems_logservices_postcode',
        systems_logservices_postcode_test_bin,
        protocol: 'gtest',
    )
endif
=======
subdir('test')
>>>>>>> c8c063b470058db44a9bd83e55881d8b0b2d15a8
