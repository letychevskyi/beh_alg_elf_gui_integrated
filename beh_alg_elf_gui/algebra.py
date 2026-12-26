"""Single import point for the sibling or installed behaviour algebra library."""
import sys
from pathlib import Path

LIBRARY = Path(__file__).resolve().parents[2] / "_BEHAVIOUR_ALGEBRA_LIB"
if LIBRARY.is_dir():
    sys.path.insert(0, str(LIBRARY))
try:
    import behaviour_modelling as lib
    from behaviour_modelling._bit_ops import SIGNATURES, compute, result_width
    from behaviour_modelling.actions import call_parts
    from behaviour_modelling.behavior_system import NodeType
    from behaviour_modelling.formulas import analyse, fmt, parse, parts
    from behaviour_modelling.parameters import assignment_target, expression
    from behaviour_modelling.parsers.act_parser import (
        _find_assignment_equal,
        parse_act_text,
    )
    from behaviour_modelling.parsers.beh_parser import parse_beh_text
    from behaviour_modelling.parsers.simple_parsers import parse_env_text
    from behaviour_modelling.parsers.text_utils import (
        split_top_level,
        strip_line_comments,
    )
finally:
    if LIBRARY.is_dir():
        sys.path.remove(str(LIBRARY))

__all__ = [
    "SIGNATURES",
    "NodeType",
    "_find_assignment_equal",
    "analyse",
    "assignment_target",
    "call_parts",
    "compute",
    "expression",
    "fmt",
    "lib",
    "parse",
    "parse_act_text",
    "parse_beh_text",
    "parse_env_text",
    "parts",
    "result_width",
    "split_top_level",
    "strip_line_comments",
]
