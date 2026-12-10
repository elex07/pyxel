#!/usr/bin/env python3
"""
Module: yaml_env_config_validator.py
Purpose: Validates environment YAML configuration files against required keys and schema types.
Usage:
    python3 yaml_env_config_validator.py --config config.yaml --schema schema.yaml
    python3 yaml_env_config_validator.py --dir /path/to/envs --schema /path/to/schema.yaml
"""

import argparse
import logging
import sys
from pathlib import Path
import yaml

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("config-validator")

TYPE_MAP = {
    "str": str,
    "int": int,
    "float": float,
    "bool": bool,
    "list": list,
    "dict": dict,
}


def load_yaml(file_path: Path) -> dict:
    """Load and parse a YAML file."""
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
            if data is None:
                return {}
            if not isinstance(data, dict):
                raise ValueError(f"YAML root in {file_path} must be a dictionary/mapping.")
            return data
    except Exception as e:
        logger.error("Failed to load YAML file %s: %s", file_path, e)
        raise


def validate_node(data: dict, schema: dict, path: str = "") -> list:
    """Recursively validate data against schema defining required keys and types."""
    errors = []

    for key, expected_type_str in schema.items():
        current_path = f"{path}.{key}" if path else key

        if key not in data:
            errors.append(f"Missing required key: '{current_path}'")
            continue

        value = data[key]

        if isinstance(expected_type_str, dict):
            if not isinstance(value, dict):
                errors.append(f"Key '{current_path}' must be of type 'dict', got '{type(value).__name__}'")
            else:
                errors.extend(validate_node(value, expected_type_str, current_path))
        else:
            if expected_type_str not in TYPE_MAP:
                errors.append(f"Schema error: Unknown type '{expected_type_str}' specified for '{current_path}'")
                continue

            expected_type = TYPE_MAP[expected_type_str]
            
            # Special handling for booleans since bool is a subclass of int in Python
            if expected_type is bool:
                if not isinstance(value, bool):
                    errors.append(f"Key '{current_path}' must be of type 'bool', got '{type(value).__name__}'")
            elif not isinstance(value, expected_type):
                errors.append(f"Key '{current_path}' must be of type '{expected_type_str}', got '{type(value).__name__}'")

    return errors


def validate_file(config_path: Path, schema_path: Path) -> bool:
    """Validate a single config file against the schema file."""
    logger.info("Validating config: %s against schema: %s", config_path, schema_path)
    try:
        config_data = load_yaml(config_path)
        schema_data = load_yaml(schema_path)
    except Exception:
        return False

    errors = validate_node(config_data, schema_data)

    if errors:
        logger.error("Validation failed for %s:", config_path)
        for err in errors:
            logger.error("  - %s", err)
        return False

    logger.info("Validation passed successfully for %s", config_path)
    return True


def main() -> int:
    """Main execution flow parsing CLI arguments and executing validation."""
    parser = argparse.ArgumentParser(
        description="Validate environment YAML configuration files against a structural schema."
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--config",
        type=Path,
        help="Path to a single environment YAML configuration file to validate."
    )
    group.add_argument(
        "--dir",
        type=Path,
        help="Directory containing multiple environment YAML configuration files to validate."
    )
    parser.add_argument(
        "--schema",
        type=Path,
        required=True,
        help="Path to the schema YAML file defining keys and types."
    )

    args = parser.parse_args()

    if not args.schema.is_file():
        logger.error("Schema file not found or invalid: %s", args.schema)
        return 2

    success = True

    if args.config:
        if not args.config.is_file():
            logger.error("Config file not found or invalid: %s", args.config)
            return 2
        success = validate_file(args.config, args.schema)
    elif args.dir:
        if not args.dir.is_dir():
            logger.error("Config directory not found or invalid: %s", args.dir)
            return 2
        
        yaml_files = list(args.dir.glob("*.yaml")) + list(args.dir.glob("*.yml"))
        if not yaml_files:
            logger.warning("No YAML files found in directory: %s", args.dir)
            return 0

        for cf in yaml_files:
            if not validate_file(cf, args.schema):
                success = False

    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
