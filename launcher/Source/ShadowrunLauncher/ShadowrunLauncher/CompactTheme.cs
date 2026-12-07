using System.Reflection;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Markup;
using System.Windows.Input;
namespace ShadowrunLauncher;
public static class CompactTheme
{
 public static StackPanel Apply(Window window,string title)
 {
  window.Width=726;window.Height=457;window.SizeToContent=SizeToContent.Manual;window.ResizeMode=ResizeMode.NoResize;window.WindowStyle=WindowStyle.None;window.WindowStartupLocation=WindowStartupLocation.CenterScreen;
  window.Background=new SolidColorBrush(Color.FromRgb(12,23,42));window.Foreground=new SolidColorBrush(Color.FromRgb(218,225,235));window.FontFamily=new FontFamily("Segoe UI");window.FontSize=13;window.UseLayoutRounding=true;window.SnapsToDevicePixels=true;
  window.Resources[typeof(Button)]=(Style)XamlReader.Parse("<Style xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation' xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml' TargetType='Button'><Setter Property='Foreground' Value='#DCE5EE'/><Setter Property='Background' Value='#1F323A'/><Setter Property='BorderBrush' Value='#5C7B80'/><Setter Property='Padding' Value='12,6'/><Setter Property='Template'><Setter.Value><ControlTemplate TargetType='Button'><Border x:Name='b' Background='{TemplateBinding Background}' BorderBrush='{TemplateBinding BorderBrush}' BorderThickness='{TemplateBinding BorderThickness}'><ContentPresenter Margin='{TemplateBinding Padding}' HorizontalAlignment='Center' VerticalAlignment='Center'/></Border><ControlTemplate.Triggers><Trigger Property='IsMouseOver' Value='True'><Setter TargetName='b' Property='Background' Value='#325345'/></Trigger><Trigger Property='IsEnabled' Value='False'><Setter TargetName='b' Property='Opacity' Value='0.45'/></Trigger></ControlTemplate.Triggers></ControlTemplate></Setter.Value></Setter></Style>");
  var assembly=Assembly.GetEntryAssembly()!.GetName().Name;var grid=new Grid();
  grid.Background=new ImageBrush(new BitmapImage(new Uri($"pack://application:,,,/{assembly};component/Images/installer_art.png"))){Stretch=Stretch.Fill};
  var panel=new StackPanel();panel.Children.Add(new TextBlock{Text=title=="UNINSTALL"?"Uninstall Shadowrun":title,FontSize=18,FontWeight=FontWeights.SemiBold,Margin=new Thickness(0,0,0,10)});
  var scroll=new ScrollViewer{Content=panel,Margin=new Thickness(279,153,37,142),VerticalScrollBarVisibility=ScrollBarVisibility.Auto,HorizontalScrollBarVisibility=ScrollBarVisibility.Disabled};grid.Children.Add(scroll);
  Button Chrome(string text,double right,Action click){var b=new Button{Content=text,Width=28,Height=28,FontSize=22,Background=Brushes.Transparent,BorderThickness=new Thickness(0),Padding=new Thickness(0),HorizontalAlignment=HorizontalAlignment.Right,VerticalAlignment=VerticalAlignment.Top,Margin=new Thickness(0,8,right,0),Foreground=new SolidColorBrush(Color.FromRgb(142,154,169))};b.Click+=(_,_)=>click();grid.Children.Add(b);return b;}
  Chrome("−",44,()=>window.WindowState=WindowState.Minimized);Chrome("×",8,()=>window.Close());
  grid.MouseLeftButtonDown+=(_,e)=>{var point=e.GetPosition(grid);if(e.ClickCount==1&&(point.X<238||(point.Y<120&&point.X<645))){window.DragMove();e.Handled=true;}};
  window.PreviewKeyDown+=(_,e)=>{if(e.Key==Key.Escape){window.Close();e.Handled=true;}};
  window.Content=grid;return panel;
 }
 public static void SetPrimary(Window window,Button button)
 {
  button.FontSize=18;button.Margin=new Thickness(259,372,31,37);button.BorderThickness=new Thickness(1);((Grid)window.Content).Children.Add(button);
 }
 public static TextBlock Text(string value)=>new(){Text=value,TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,0,0,8)};
}
