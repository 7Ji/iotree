# Repository instructions

- Agents must not edit, overwrite, rename, or delete `AGENTS.md`. This file is
  maintained by the user.
- `DESIGN.md` is the canonical source of truth for behavior, CLI dispatch,
  collection, data interpretation, rendering, and testing. Do not include
  host observations, hardware-specific inventories, or hardware-based proof as
  justification in it; state general behavioral requirements directly.
- No 'versioned' API or compatibility to old code, this is the only one snapshot
  of code and design; no test check for old cases
- Don't mention 'instead of' the old behaviour or 'fixed' whatever, don't use
  commit ID for reference; the whole repo should make sense when archived without
  git history
- Before intentionally changing a contract, update `DESIGN.md`, then the affected
  then implementation and tests. Keep them consistent in the same change.
- If code disagrees with the design, treat that as an implementation defect
  unless the design is deliberately revised first. Do not silently turn existing
  code behavior into the specification.
- `README.md` is user-facing index, avoid updating it or expanding it to contain
  more than a new index
- `tests/` is the test directory. Only test the main executable alone. Checking
  for documentation should only be in-session action, never as a test case here.
- If user strated a session with an exact command to create a review batch,
  consider user "does not know" how to review stuffs outside the path already
  being used, and do not create uniquely named / temporary reviews, just re-create
  the review if needed; other /tmp or alike leftovers are also considered harmful
  by the user and they WILL nuke them before you read them back
