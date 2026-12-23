permit (
  principal,
  action in [
    Action::"view",
    Action::"edit", // edit is needed for drafts
  ],
  resource, // any resource
  // no more scope
) // end of scope
when
{
  principal.ip.isInRange(
    ip("10.0.0.0/8"), // office network
  ) &&
  context.tags.containsAny([
    "public",
    "internal" // first
    , // second
    // third
  ]) &&
  {
    "team": principal.team,
    "level": 3, // senior
  } == context.required
};

permit (
  principal,
  action,
  resource
  // before the comma
  ,
);
