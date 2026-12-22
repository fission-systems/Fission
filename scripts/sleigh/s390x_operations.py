"""What the two `apply_s390x_*.py` share: rewriting one file of the specification."""
import re

from s390x_bodies import Bodies, without_unused_operations

SHARED = r"\b(lane_\w+|carryless_multiply|fused_multiply_(?:add|sub)|round_to_integral)\("


def rewritten(text, families):
    spec = Bodies()
    for family in families:
        family(spec)
    return spec.rewrite(text)


def declared(texts):
    """`texts` of the files in the order they are included, where only operations in use are declared."""
    whole = "\n".join(texts)
    defined = set(re.findall(r"^define pcodeop (\w+);", whole, re.M))
    called = {name for name in re.findall(SHARED, whole)} - defined
    lines = "".join(f"define pcodeop {name};\n" for name in sorted(called))
    return lines, [without_unused_operations(text, whole) for text in texts]
