"""Shared optional native kernels for Check Point backup ingestion."""

from fwmigrate.native_runtime import load_extension

NATIVE = load_extension("fwmigrate.collection.checkpoint._checkpoint_native", feature="checkpoint_backup")
