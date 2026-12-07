using System;
using System.IO;
public static class InstallPaths
{
 public static string Validate(string value)
 {
  if(string.IsNullOrWhiteSpace(value)||!Path.IsPathFullyQualified(value))throw new IOException("Choose a full parent-folder path.");
  var parent=Path.TrimEndingDirectorySeparator(Path.GetFullPath(value));
  return Path.GetFileName(parent).Equals("Shadowrun",StringComparison.OrdinalIgnoreCase)?parent:Path.Combine(parent,"Shadowrun");
 }
}
