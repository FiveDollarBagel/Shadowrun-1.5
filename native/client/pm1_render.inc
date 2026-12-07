/* Player Info uses the same live HD atlas, palette and saved D3D state as MI. */
static void pm_geometry(float width,float height){
 float sx=width/1175.0f,sy=height/660.0f;WORD line[224];DWORD i;
 static const WORD *labels[]={L"TEAM",L"RACE",L"PING",L"CONNECTION",L"PLAYER ID"};
 g_cv_vertices=0;
 cv_box(230*sx,132*sy,650*sx,390*sy,0xed182032UL);
 cv_box(230*sx,132*sy,3*sx,80*sy,g_pm_team_colour);
 ui16_line(g_ui15_fields[0].text,0,line);ui16_label(252,148,line,0xffe1e8f0UL,24,860,sx,sy);
 ui16_line(g_ui15_fields[0].text,1,line);ui16_label(254,184,line,0xffaebed1UL,13,860,sx,sy);
 for(i=0;i<5;i++){
  float y=225+i*47;
  cv_box(246*sx,y*sy,618*sx,43*sy,i&1?0xc21d2639UL:0xc2252f43UL);
  ui16_label(262,y+13,labels[i],0xff94a3b8UL,12,425,sx,sy);
  ui16_line(g_ui15_fields[0].text,2+i,line);
  if(i==2)cv_box(433*sx,(y+18)*sy,6*sx,6*sy,g_pm_ping_colour);
  ui16_label(450,y+11,line,i==0?g_pm_team_colour:0xffe1e8f0UL,16,850,sx,sy);
 }
 ui16_line(g_ui15_fields[0].text,7,line);ui16_label(254,480,line,0xff94a3b8UL,12,855,sx,sy);
 for(i=0;i<g_cv_vertices;i++)g_cv_vertex[i].x+=MI_CENTER_X*sx;
}
