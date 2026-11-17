#!/usr/bin/env python3

import argparse
import sys
from pathlib import Path
from urllib.parse import urlparse
from xml.etree import ElementTree
from xml.sax.saxutils import quoteattr

EDMX = "{http://docs.oasis-open.org/odata/ns/edmx}"
EDM = "{http://docs.oasis-open.org/odata/ns/edm}"
DMTF_SCHEMA_HOST = "redfish.dmtf.org"
DMTF_SCHEMA_BASE_URI = "http://redfish.dmtf.org/schemas/v1/"


def get_xml_files(directory):
    return sorted(path for path in directory.glob("*.xml"))


def list_inputs(base_dir, csdl_dir, installed_dir):
    installed_paths = (
        path
        for path in get_xml_files(installed_dir)
        if (csdl_dir / path.name).is_file()
    )
    for path in [*get_xml_files(csdl_dir), *installed_paths]:
        print(path.relative_to(base_dir))


def get_schema_uris(csdl_dir):
    schema_uris = {}
    for path in get_xml_files(csdl_dir):
        root = ElementTree.parse(path).getroot()
        for reference in root.findall(EDMX + "Reference"):
            uri = reference.get("Uri", "")
            parsed_uri = urlparse(uri)
            if parsed_uri.hostname != DMTF_SCHEMA_HOST:
                continue
            filename = Path(parsed_uri.path).name
            if not filename.endswith("_v1.xml"):
                continue
            schema_uris.setdefault(filename, set()).add(uri)
    return schema_uris


def generate_references(csdl_dir, installed_dir):
    schema_uris = get_schema_uris(csdl_dir)
    included_namespaces = set()
    references = []

    for installed_path in get_xml_files(installed_dir):
        schema_path = csdl_dir / installed_path.name
        if not schema_path.is_file():
            print(
                f"warning: skipping {installed_path.name}: "
                f"missing CSDL source {schema_path}",
                file=sys.stderr,
            )
            continue

        root = ElementTree.parse(schema_path).getroot()
        data_services = root.find(EDMX + "DataServices")
        if data_services is None:
            raise RuntimeError(f"Missing edmx:DataServices in {schema_path}")

        namespaces = []
        for schema in data_services.findall(EDM + "Schema"):
            namespace = schema.get("Namespace")
            if namespace and namespace not in included_namespaces:
                included_namespaces.add(namespace)
                namespaces.append(namespace)

        if not namespaces:
            continue

        uris = schema_uris.get(installed_path.name, set())
        if len(uris) > 1:
            raise RuntimeError(
                f"Multiple DMTF schema URLs found for {installed_path.name}: "
                f"{', '.join(sorted(uris))}"
            )
        uri = next(iter(uris), DMTF_SCHEMA_BASE_URI + installed_path.name)

        references.append(f"    <edmx:Reference Uri={quoteattr(uri)}>\n")
        for namespace in namespaces:
            alias = (
                ' Alias="Redfish"'
                if namespace.startswith("RedfishExtensions")
                else ""
            )
            references.append(
                f"        <edmx:Include Namespace={quoteattr(namespace)}"
                f"{alias}/>\n"
            )
        references.append("    </edmx:Reference>\n")

    return "".join(references)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--list-inputs", action="store_true")
    parser.add_argument("base_dir", type=Path)
    parser.add_argument("csdl_dir", type=Path)
    parser.add_argument("installed_dir", type=Path)
    parser.add_argument("output", type=Path, nargs="?")
    args = parser.parse_args()

    if args.list_inputs:
        list_inputs(args.base_dir, args.csdl_dir, args.installed_dir)
        return
    if args.output is None:
        parser.error("output is required unless --list-inputs is specified")

    metadata_references = generate_references(args.csdl_dir, args.installed_dir)
    args.output.write_text(metadata_references, encoding="utf-8")


if __name__ == "__main__":
    main()
