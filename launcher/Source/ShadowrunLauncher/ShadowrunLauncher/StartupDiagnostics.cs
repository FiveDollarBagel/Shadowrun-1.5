using System.IO;
using System.Windows;
namespace ShadowrunLauncher;
public static class StartupDiagnostics
{
 public static string Write(Exception error,string component)
 {
  var path=Path.Combine(Path.GetTempPath(),"Shadowrun-"+component+"-Startup.txt");
  try{File.AppendAllText(path,DateTimeOffset.Now.ToString("O")+"\n"+error+"\n\n");}catch{}
  return path;
 }
 public static void Fail(Exception error,string component)
 {
  var log=Write(error,component);
  try{MessageBox.Show("Shadowrun could not open.\n\n"+error.Message+"\n\nDetails saved to:\n"+log,"Shadowrun "+component,MessageBoxButton.OK,MessageBoxImage.Error);}catch{}
 }
}
