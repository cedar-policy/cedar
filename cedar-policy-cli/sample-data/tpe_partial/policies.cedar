@id("has-nickname")
permit (
  principal,
  action == Action::"View",
  resource
)
when { principal has nickname };

@id("has-mfa")
permit (
  principal,
  action == Action::"Read",
  resource
)
when { context has mfa };
