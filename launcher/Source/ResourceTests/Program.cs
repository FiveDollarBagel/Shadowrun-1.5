using System.Resources;
var required=new[]{"images/installer_art.png","images/bg.png","images/logo_shadowrun.png","fonts/shadowrun regular.ttf"};
foreach(var path in args){using var reader=new ResourceReader(path);var names=new HashSet<string>(StringComparer.OrdinalIgnoreCase);var e=reader.GetEnumerator();while(e.MoveNext())names.Add(Uri.UnescapeDataString((string)e.Key));foreach(var name in required)if(!names.Contains(name))throw new Exception("Missing theme asset: "+name+" in "+path);Console.WriteLine("PASS theme images and font embedded: "+Path.GetFileName(path));}
