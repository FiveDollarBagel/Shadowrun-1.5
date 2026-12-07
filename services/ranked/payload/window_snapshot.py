"""Capture only the RI3 Xvfb display, inside its mount namespace; no extra packages."""
import ctypes as c
from pathlib import Path
import sys

class XImage(c.Structure):
 _fields_=[('width',c.c_int),('height',c.c_int),('xoffset',c.c_int),('format',c.c_int),
           ('data',c.c_void_p),('byte_order',c.c_int),('bitmap_unit',c.c_int),('bitmap_bit_order',c.c_int),
           ('bitmap_pad',c.c_int),('depth',c.c_int),('bytes_per_line',c.c_int),('bits_per_pixel',c.c_int),
           ('red_mask',c.c_ulong),('green_mask',c.c_ulong),('blue_mask',c.c_ulong)]

def main():
 output=Path(sys.argv[1])
 lib=c.CDLL('libX11.so.6')
 def function(name,args,result):
  f=getattr(lib,name);f.argtypes=args;f.restype=result;return f
 open_display=function('XOpenDisplay',[c.c_char_p],c.c_void_p)
 close_display=function('XCloseDisplay',[c.c_void_p],c.c_int)
 screen=function('XDefaultScreen',[c.c_void_p],c.c_int)
 width=function('XDisplayWidth',[c.c_void_p,c.c_int],c.c_int)
 height=function('XDisplayHeight',[c.c_void_p,c.c_int],c.c_int)
 root=function('XRootWindow',[c.c_void_p,c.c_int],c.c_ulong)
 get_image=function('XGetImage',[c.c_void_p,c.c_ulong,c.c_int,c.c_int,c.c_uint,c.c_uint,c.c_ulong,c.c_int],c.POINTER(XImage))
 destroy=function('XDestroyImage',[c.POINTER(XImage)],c.c_int)
 display=open_display(None)
 if not display:raise RuntimeError('Could not open the test X display')
 image=None
 try:
  n=screen(display);w=width(display,n);h=height(display,n)
  if not (0<w<=1920 and 0<h<=1200):raise RuntimeError('Unexpected test display size')
  image=get_image(display,root(display,n),0,0,w,h,c.c_ulong(-1).value,2)
  if not image:raise RuntimeError('Test display capture unavailable')
  info=image.contents
  if info.bits_per_pixel!=32 or info.byte_order!=0 or (info.red_mask,info.green_mask,info.blue_mask)!=(0xff0000,0xff00,0xff):raise RuntimeError('Unexpected X image format')
  if not w*4<=info.bytes_per_line<=w*4+4096:raise RuntimeError('Unexpected X image stride')
  pixels=c.string_at(info.data,info.bytes_per_line*h);rgb=bytearray(w*h*3)
  for y in range(h):
   row=pixels[y*info.bytes_per_line:y*info.bytes_per_line+w*4]
   start=y*w*3;end=start+w*3
   rgb[start:end:3]=row[2::4];rgb[start+1:end:3]=row[1::4];rgb[start+2:end:3]=row[0::4]
  with output.open('xb') as f:f.write(('P6\n%d %d\n255\n'%(w,h)).encode()+rgb)
 finally:
  if image:destroy(image)
  close_display(display)

if __name__=='__main__':
 try:main()
 except Exception as exc:print(type(exc).__name__+': test display capture unavailable');raise SystemExit(1)
