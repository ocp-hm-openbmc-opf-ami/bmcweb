dmtf_schema_opt = get_option('bmcweb-install-dmtf-schema')

<<<<<<< HEAD
=======
if dmtf_schema_opt != 'enabled'
    python3_prog = import('python').find_installation('python3')
    metadata_reference_generator = files('metadata_references.py')[0]
    metadata_reference_inputs = run_command(
        python3_prog,
        metadata_reference_generator,
        '--list-inputs',
        meson.current_source_dir(),
        meson.current_source_dir() / 'csdl',
        meson.current_source_dir() / 'installed',
        check: true,
    ).stdout().strip().split('\n')

    custom_target(
        'dmtf-metadata-references',
        input: files(metadata_reference_inputs) + [metadata_reference_generator],
        output: 'dmtf_metadata_references.xml',
        command: [
            python3_prog,
            metadata_reference_generator,
            meson.current_source_dir(),
            meson.current_source_dir() / 'csdl',
            meson.current_source_dir() / 'installed',
            '@OUTPUT@',
        ],
        install: true,
        install_dir: join_paths(get_option('datadir'), 'www/redfish/v1'),
    )
endif

>>>>>>> c8c063b470058db44a9bd83e55881d8b0b2d15a8
if dmtf_schema_opt == 'enabled'
    install_subdir(
        'installed',
        install_dir: 'share/www/redfish/v1/schema',
        strip_directory: true,
        follow_symlinks: true,
    )
endif

if dmtf_schema_opt != 'disabled'
    install_subdir(
        'json-schema-installed',
        install_dir: 'share/www/redfish/v1/JsonSchemas',
        strip_directory: true,
        follow_symlinks: true,
    )
endif
