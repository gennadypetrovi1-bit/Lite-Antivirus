#include <cstdio>
#include <cmath>
#include <algorithm>
int main(){
 FILE* f=fopen("cpp/lite.ico","wb");if(!f)return 1;
 auto put=[&](unsigned v,int n=4){while(n--){fputc(v&255,f);v>>=8;}};
 int sizes[]={16,24,32,48,64,128,256};
 put(0,2);put(1,2);put(7,2);int off=6+16*7;
 for(int n:sizes){int s=40+4*n*n+4*n*((n+31)/32);
 put(n,1);put(n,1);put(0,2);put(1,2);put(32,2);put(s);put(off);off+=s;}
 for(int n:sizes){
 put(40);put(n);put(2*n);put(1,2);put(32,2);put(0);put(n*n*4);for(int i=0;i<4;i++)put(0);
 for(int j=n-1;j>=0;j--)for(int i=0;i<n;i++){
 int a=0,c=0;
 for(int k=0;k<16;k++){
 double x=(i+(k%4+.5)/4)/n,y=(j+(k/4+.5)/4)/n,u=fabs(x-.5);
 if(u>.414||y<.025+.34*u||y>.975-.52*u-1.6*u*u||y>.42+sqrt(std::max(0.,.172-u*u)))continue;
 a++;
 auto seg=[&](double X,double Y,double dx,double dy){
 double t=std::clamp(((x-X)*dx+(y-Y)*dy)/(dx*dx+dy*dy),0.,1.);return hypot(x-X-t*dx,y-Y-t*dy)<.061;};
 if(seg(.292,.458,.145,.145)||seg(.437,.603,.279,-.292))c++;
 }
 double t=double(j)/n;
 for(int col:{int(164-54*t),int(198-72*t),10})put(a?(col*(a-c)+255*c)/a:0,1);put(a*255/16,1);
 }
 for(int j=0;j<n*((n+31)/32);j++)put(0);
 }
 fclose(f);
}
