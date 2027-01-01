namespace Fenxiang.App.UI;

/// <summary>
/// Build-time switch for the GitHub release update check. Disabled in this
/// clipboard fork build so the app never queries GitHub releases or prompts to
/// install upstream binaries over the local changes.
/// </summary>
internal static class UpdatePolicy
{
    // Intentionally a property (not a const) so the disabled branches do not
    // trigger CS0162 unreachable-code warnings at the call sites.
    public static bool UpdateCheckEnabled => false;
}
