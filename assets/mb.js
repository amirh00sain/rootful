/* Motion blur on moving elements — taken from musicxs (web/js/app.js) */
const MB=(()=>{const NS="http://www.w3.org/2000/svg",reduce=matchMedia("(prefers-reduced-motion:reduce)").matches;let defs=null,n=0;
 const init=()=>{if(defs)return;const s=document.createElementNS(NS,"svg");s.setAttribute("width","0");s.setAttribute("height","0");s.style.cssText="position:absolute;pointer-events:none";defs=document.createElementNS(NS,"defs");s.appendChild(defs);document.body.appendChild(s)};
 const make=el=>{init();const f=document.createElementNS(NS,"filter"),id="mb"+(++n),g=document.createElementNS(NS,"feGaussianBlur");f.id=id;f.setAttribute("x","-30%");f.setAttribute("y","-30%");f.setAttribute("width","160%");f.setAttribute("height","160%");f.setAttribute("color-interpolation-filters","sRGB");g.setAttribute("stdDeviation","0 0");f.appendChild(g);defs.appendChild(f);return el._mb={id,g,on:false,run:false}};
 function watch(el,o){if(!el||reduce)return;o=o||{};const m=el._mb||make(el);if(m.run)return;
  const k=o.k||.2,mx=o.max||12,grace=o.grace==null?450:o.grace,idle=o.idle||10,pos=o.pos||(()=>{const r=el.getBoundingClientRect();return[r.left,r.top]});
  let[px,py]=pos(),vx=0,vy=0,still=0;const t0=performance.now();m.run=true;
  const tick=()=>{const[x,y]=pos();vx+=(Math.abs(x-px)-vx)*.3;vy+=(Math.abs(y-py)-vy)*.3;px=x;py=y;
   const sx=Math.min(mx,vx*k),sy=Math.min(mx,vy*k),t=performance.now()-t0;
   if(sx>.3||sy>.3){m.g.setAttribute("stdDeviation",sx.toFixed(2)+" "+sy.toFixed(2));if(!m.on){el.style.filter="url(#"+m.id+")";m.on=true}still=0}
   else{if(m.on){el.style.filter="";m.on=false}still++}
   if(t>(o.dur||3000)||(t>grace&&still>idle)){if(m.on){el.style.filter="";m.on=false}m.run=false;return}
   requestAnimationFrame(tick)};requestAnimationFrame(tick)}
 return{watch}})();

window.MB=MB;
