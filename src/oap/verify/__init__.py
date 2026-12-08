"""Empirical verification engine: control-versus-variable signal diffing."""

from oap.verify.diff import (
    DiffReport,
    DiffWarning,
    SignalClassification,
    SignalDiff,
    WarningCode,
    check_shared_bug_control,
    diff_control_vs_variable,
)

__all__ = [
    "DiffReport",
    "DiffWarning",
    "SignalClassification",
    "SignalDiff",
    "WarningCode",
    "check_shared_bug_control",
    "diff_control_vs_variable",
]
