"""Shared optional native kernels for Check Point backup ingestion."""

from fwmigrate.native_runtime import extension_reference

NATIVE = extension_reference("fwmigrate.collection.checkpoint._checkpoint_native", feature="checkpoint_backup")
