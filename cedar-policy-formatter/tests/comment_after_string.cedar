// A comment on its own line should stay there when the line before it ends with
// a string literal (#2803).
permit(principal, action, resource) when {
    principal.role == "admin"
    // only for active users
    && principal.active
} unless {
    context.tags == {
        env: "prod"
        // add more tags here
    }
};

// Formatting should not change a policy that is already formatted.
permit (principal, action, resource)
when
{
  principal.role == "admin"
  // only for active users
  &&
  principal.active
};
