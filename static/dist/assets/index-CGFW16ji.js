var tr=e=>{throw TypeError(e)};var ao=(e,t,s)=>t.has(e)||tr("Cannot "+s);var Ma=(e,t,s)=>(ao(e,t,"read from private field"),s?s.call(e):t.get(e)),Is=(e,t,s)=>t.has(e)?tr("Cannot add the same private member more than once"):t instanceof WeakSet?t.add(e):t.set(e,s);(function(){const t=document.createElement("link").relList;if(t&&t.supports&&t.supports("modulepreload"))return;for(const u of document.querySelectorAll('link[rel="modulepreload"]'))r(u);new MutationObserver(u=>{for(const i of u)if(i.type==="childList")for(const h of i.addedNodes)h.tagName==="LINK"&&h.rel==="modulepreload"&&r(h)}).observe(document,{childList:!0,subtree:!0});function s(u){const i={};return u.integrity&&(i.integrity=u.integrity),u.referrerPolicy&&(i.referrerPolicy=u.referrerPolicy),u.crossOrigin==="use-credentials"?i.credentials="include":u.crossOrigin==="anonymous"?i.credentials="omit":i.credentials="same-origin",i}function r(u){if(u.ep)return;u.ep=!0;const i=s(u);fetch(u.href,i)}})();const ar=!1;var Bs=Array.isArray,so=Array.prototype.indexOf,Ms=Array.from,ro=Object.defineProperty,$a=Object.getOwnPropertyDescriptor,oo=Object.getOwnPropertyDescriptors,io=Object.prototype,no=Array.prototype,Sr=Object.getPrototypeOf,sr=Object.isExtensible;function lo(e){return typeof e=="function"}const ca=()=>{};function co(e){for(var t=0;t<e.length;t++)e[t]()}const Zt=2,xr=4,ks=8,Ss=16,_a=32,Oa=64,vs=128,Lt=256,ps=512,At=1024,ha=2048,Da=4096,da=8192,xs=16384,qr=32768,as=65536,uo=1<<17,vo=1<<19,Tr=1<<20,Ns=1<<21,Ea=Symbol("$state"),po=Symbol("legacy props"),fo=Symbol("");function Er(e){return e===this.v}function Rr(e,t){return e!=e?t==t:e!==t||e!==null&&typeof e=="object"||typeof e=="function"}function _o(e,t){return e!==t}function Hs(e){return!Rr(e,this.v)}function ho(e){throw new Error("https://svelte.dev/e/effect_in_teardown")}function mo(){throw new Error("https://svelte.dev/e/effect_in_unowned_derived")}function bo(e){throw new Error("https://svelte.dev/e/effect_orphan")}function go(){throw new Error("https://svelte.dev/e/effect_update_depth_exceeded")}function wo(e){throw new Error("https://svelte.dev/e/props_invalid_value")}function yo(){throw new Error("https://svelte.dev/e/state_descriptors_fixed")}function ko(){throw new Error("https://svelte.dev/e/state_prototype_fixed")}function So(){throw new Error("https://svelte.dev/e/state_unsafe_mutation")}let Ua=!1,xo=!1;function qo(){Ua=!0}const Js=1,Vs=2,Cr=4,To=8,Eo=16,Ro=1,Co=2,Io=4,Ao=8,Po=16,$o=1,No=2,Oo=4,Do=1,Uo=2,mt=Symbol(),jo="http://www.w3.org/1999/xhtml";function Lo(e){throw new Error("https://svelte.dev/e/lifecycle_outside_component")}let tt=null;function rr(e){tt=e}function Pt(e,t=!1,s){var r=tt={p:tt,c:null,d:!1,e:null,m:!1,s:e,x:null,l:null};Ua&&!t&&(tt.l={s:null,u:null,r1:[],r2:Wa(!1)}),jr(()=>{r.d=!0})}function $t(e){const t=tt;if(t!==null){const h=t.e;if(h!==null){var s=He,r=ze;t.e=null;try{for(var u=0;u<h.length;u++){var i=h[u];ea(i.effect),zt(i.reaction),za(i.fn)}}finally{ea(s),zt(r)}}tt=t.p,t.m=!0}return{}}function ja(){return!Ua||tt!==null&&tt.l===null}function at(e,t){if(typeof e!="object"||e===null||Ea in e)return e;const s=Sr(e);if(s!==io&&s!==no)return e;var r=new Map,u=Bs(e),i=x(0),h=ze,g=k=>{var m=ze;zt(h);var b;return b=k(),zt(m),b};return u&&r.set("length",x(e.length)),new Proxy(e,{defineProperty(k,m,b){(!("value"in b)||b.configurable===!1||b.enumerable===!1||b.writable===!1)&&yo();var w=r.get(m);return w===void 0?(w=g(()=>x(b.value)),r.set(m,w)):o(w,g(()=>at(b.value))),!0},deleteProperty(k,m){var b=r.get(m);if(b===void 0)m in k&&r.set(m,g(()=>x(mt)));else{if(u&&typeof m=="string"){var w=r.get("length"),l=Number(m);Number.isInteger(l)&&l<w.v&&o(w,l)}o(b,mt),or(i)}return!0},get(k,m,b){var d;if(m===Ea)return e;var w=r.get(m),l=m in k;if(w===void 0&&(!l||(d=$a(k,m))!=null&&d.writable)&&(w=g(()=>x(at(l?k[m]:mt))),r.set(m,w)),w!==void 0){var v=a(w);return v===mt?void 0:v}return Reflect.get(k,m,b)},getOwnPropertyDescriptor(k,m){var b=Reflect.getOwnPropertyDescriptor(k,m);if(b&&"value"in b){var w=r.get(m);w&&(b.value=a(w))}else if(b===void 0){var l=r.get(m),v=l==null?void 0:l.v;if(l!==void 0&&v!==mt)return{enumerable:!0,configurable:!0,value:v,writable:!0}}return b},has(k,m){var v;if(m===Ea)return!0;var b=r.get(m),w=b!==void 0&&b.v!==mt||Reflect.has(k,m);if(b!==void 0||He!==null&&(!w||(v=$a(k,m))!=null&&v.writable)){b===void 0&&(b=g(()=>x(w?at(k[m]):mt)),r.set(m,b));var l=a(b);if(l===mt)return!1}return w},set(k,m,b,w){var y;var l=r.get(m),v=m in k;if(u&&m==="length")for(var d=b;d<l.v;d+=1){var p=r.get(d+"");p!==void 0?o(p,mt):d in k&&(p=g(()=>x(mt)),r.set(d+"",p))}l===void 0?(!v||(y=$a(k,m))!=null&&y.writable)&&(l=g(()=>x(void 0)),o(l,g(()=>at(b))),r.set(m,l)):(v=l.v!==mt,o(l,g(()=>at(b))));var _=Reflect.getOwnPropertyDescriptor(k,m);if(_!=null&&_.set&&_.set.call(w,b),!v){if(u&&typeof m=="string"){var A=r.get("length"),T=Number(m);Number.isInteger(T)&&T>=A.v&&o(A,T+1)}or(i)}return!0},ownKeys(k){a(i);var m=Reflect.ownKeys(k).filter(l=>{var v=r.get(l);return v===void 0||v.v!==mt});for(var[b,w]of r)w.v!==mt&&!(b in k)&&m.push(b);return m},setPrototypeOf(){ko()}})}function or(e,t=1){o(e,e.v+t)}function ir(e){return e!==null&&typeof e=="object"&&Ea in e?e[Ea]:e}function zo(e,t){return Object.is(ir(e),ir(t))}const Ga=new Map;function Wa(e,t){var s={f:0,v:e,reactions:null,equals:Er,rv:0,wv:0};return s}function x(e,t){const s=Wa(e);return Vr(s),s}function Ir(e,t=!1){var r;const s=Wa(e);return t||(s.equals=Hs),Ua&&tt!==null&&tt.l!==null&&((r=tt.l).s??(r.s=[])).push(s),s}function o(e,t,s=!1){ze!==null&&!Xt&&ja()&&(ze.f&(Zt|Ss))!==0&&!(yt!=null&&yt.includes(e))&&So();let r=s?at(t):t;return Os(e,r)}function Os(e,t){if(!e.equals(t)){var s=e.v;rs?Ga.set(e,t):Ga.set(e,s),e.v=t,e.wv=Gr(),Ar(e,ha),ja()&&He!==null&&(He.f&At)!==0&&(He.f&(_a|Oa))===0&&(jt===null?Xo([e]):jt.push(e))}return t}function Ar(e,t){var s=e.reactions;if(s!==null)for(var r=ja(),u=s.length,i=0;i<u;i++){var h=s[i],g=h.f;(g&ha)===0&&(!r&&h===He||(ta(h,t),(g&(At|Lt))!==0&&((g&Zt)!==0?Ar(h,Da):Cs(h))))}}let Bo=!1;var nr,Pr,$r,Nr;function Mo(){if(nr===void 0){nr=window,Pr=/Firefox/.test(navigator.userAgent);var e=Element.prototype,t=Node.prototype,s=Text.prototype;$r=$a(t,"firstChild").get,Nr=$a(t,"nextSibling").get,sr(e)&&(e.__click=void 0,e.__className=void 0,e.__attributes=null,e.__style=void 0,e.__e=void 0),sr(s)&&(s.__t=void 0)}}function qs(e=""){return document.createTextNode(e)}function fs(e){return $r.call(e)}function Ts(e){return Nr.call(e)}function c(e,t){return fs(e)}function me(e,t){{var s=fs(e);return s instanceof Comment&&s.data===""?Ts(s):s}}function n(e,t=1,s=!1){let r=e;for(;t--;)r=Ts(r);return r}function Ho(e){e.textContent=""}function Ya(e){var t=Zt|ha,s=ze!==null&&(ze.f&Zt)!==0?ze:null;return He===null||s!==null&&(s.f&Lt)!==0?t|=Lt:He.f|=Tr,{ctx:tt,deps:null,effects:null,equals:Er,f:t,fn:e,reactions:null,rv:0,v:null,wv:0,parent:s??He}}function ht(e){const t=Ya(e);return Vr(t),t}function Or(e){const t=Ya(e);return t.equals=Hs,t}function Dr(e){var t=e.effects;if(t!==null){e.effects=null;for(var s=0;s<t.length;s+=1)pa(t[s])}}function Jo(e){for(var t=e.parent;t!==null;){if((t.f&Zt)===0)return t;t=t.parent}return null}function Vo(e){var t,s=He;ea(Jo(e));try{Dr(e),t=Yr(e)}finally{ea(s)}return t}function Ur(e){var t=Vo(e),s=(Sa||(e.f&Lt)!==0)&&e.deps!==null?Da:At;ta(e,s),e.equals(t)||(e.v=t,e.wv=Gr())}function Fo(e){He===null&&ze===null&&bo(),ze!==null&&(ze.f&Lt)!==0&&He===null&&mo(),rs&&ho()}function Go(e,t){var s=t.last;s===null?t.last=t.first=e:(s.next=e,e.prev=s,t.last=e)}function La(e,t,s,r=!0){var u=He,i={ctx:tt,deps:null,nodes_start:null,nodes_end:null,f:e|ha,first:null,fn:t,last:null,next:null,parent:u,prev:null,teardown:null,transitions:null,wv:0};if(s)try{Ws(i),i.f|=qr}catch(k){throw pa(i),k}else t!==null&&Cs(i);var h=s&&i.deps===null&&i.first===null&&i.nodes_start===null&&i.teardown===null&&(i.f&(Tr|vs))===0;if(!h&&r&&(u!==null&&Go(i,u),ze!==null&&(ze.f&Zt)!==0)){var g=ze;(g.effects??(g.effects=[])).push(i)}return i}function jr(e){const t=La(ks,null,!1);return ta(t,At),t.teardown=e,t}function Lr(e){Fo();var t=He!==null&&(He.f&_a)!==0&&tt!==null&&!tt.m;if(t){var s=tt;(s.e??(s.e=[])).push({fn:e,effect:He,reaction:ze})}else{var r=za(e);return r}}function Wo(e){const t=La(Oa,e,!0);return(s={})=>new Promise(r=>{s.outro?Ka(t,()=>{pa(t),r(void 0)}):(pa(t),r(void 0))})}function za(e){return La(xr,e,!1)}function Fs(e){return La(ks,e,!0)}function Z(e,t=[],s=Ya){const r=t.map(s);return ss(()=>e(...r.map(a)))}function ss(e,t=0){return La(ks|Ss|t,e,!0)}function Ca(e,t=!0){return La(ks|_a,e,!0,t)}function zr(e){var t=e.teardown;if(t!==null){const s=rs,r=ze;lr(!0),zt(null);try{t.call(null)}finally{lr(s),zt(r)}}}function Br(e,t=!1){var s=e.first;for(e.first=e.last=null;s!==null;){var r=s.next;(s.f&Oa)!==0?s.parent=null:pa(s,t),s=r}}function Yo(e){for(var t=e.first;t!==null;){var s=t.next;(t.f&_a)===0&&pa(t),t=s}}function pa(e,t=!0){var s=!1;if((t||(e.f&vo)!==0)&&e.nodes_start!==null){for(var r=e.nodes_start,u=e.nodes_end;r!==null;){var i=r===u?null:Ts(r);r.remove(),r=i}s=!0}Br(e,t&&!s),gs(e,0),ta(e,xs);var h=e.transitions;if(h!==null)for(const k of h)k.stop();zr(e);var g=e.parent;g!==null&&g.first!==null&&Mr(e),e.next=e.prev=e.teardown=e.ctx=e.deps=e.fn=e.nodes_start=e.nodes_end=null}function Mr(e){var t=e.parent,s=e.prev,r=e.next;s!==null&&(s.next=r),r!==null&&(r.prev=s),t!==null&&(t.first===e&&(t.first=r),t.last===e&&(t.last=s))}function Ka(e,t){var s=[];Gs(e,s,!0),Hr(s,()=>{pa(e),t&&t()})}function Hr(e,t){var s=e.length;if(s>0){var r=()=>--s||t();for(var u of e)u.out(r)}else t()}function Gs(e,t,s){if((e.f&da)===0){if(e.f^=da,e.transitions!==null)for(const h of e.transitions)(h.is_global||s)&&t.push(h);for(var r=e.first;r!==null;){var u=r.next,i=(r.f&as)!==0||(r.f&_a)!==0;Gs(r,t,i?s:!1),r=u}}}function _s(e){Jr(e,!0)}function Jr(e,t){if((e.f&da)!==0){e.f^=da,(e.f&At)===0&&(e.f^=At),os(e)&&(ta(e,ha),Cs(e));for(var s=e.first;s!==null;){var r=s.next,u=(s.f&as)!==0||(s.f&_a)!==0;Jr(s,u?t:!1),s=r}if(e.transitions!==null)for(const i of e.transitions)(i.is_global||t)&&i.in()}}let hs=[];function Ko(){var e=hs;hs=[],co(e)}function Es(e){hs.length===0&&queueMicrotask(Ko),hs.push(e)}let us=!1,Ds=!1,ms=null,Ra=!1,rs=!1;function lr(e){rs=e}let ds=[];let ze=null,Xt=!1;function zt(e){ze=e}let He=null;function ea(e){He=e}let yt=null;function Qo(e){yt=e}function Vr(e){ze!==null&&ze.f&Ns&&(yt===null?Qo([e]):yt.push(e))}let bt=null,It=0,jt=null;function Xo(e){jt=e}let Fr=1,bs=0,Sa=!1;function Gr(){return++Fr}function os(e){var w;var t=e.f;if((t&ha)!==0)return!0;if((t&Da)!==0){var s=e.deps,r=(t&Lt)!==0;if(s!==null){var u,i,h=(t&ps)!==0,g=r&&He!==null&&!Sa,k=s.length;if(h||g){var m=e,b=m.parent;for(u=0;u<k;u++)i=s[u],(h||!((w=i==null?void 0:i.reactions)!=null&&w.includes(m)))&&(i.reactions??(i.reactions=[])).push(m);h&&(m.f^=ps),g&&b!==null&&(b.f&Lt)===0&&(m.f^=Lt)}for(u=0;u<k;u++)if(i=s[u],os(i)&&Ur(i),i.wv>e.wv)return!0}(!r||He!==null&&!Sa)&&ta(e,At)}return!1}function Zo(e,t){for(var s=t;s!==null;){if((s.f&vs)!==0)try{s.fn(e);return}catch{s.f^=vs}s=s.parent}throw us=!1,e}function ei(e){return(e.f&xs)===0&&(e.parent===null||(e.parent.f&vs)===0)}function Rs(e,t,s,r){if(us){if(s===null&&(us=!1),ei(t))throw e;return}s!==null&&(us=!0);{Zo(e,t);return}}function Wr(e,t,s=!0){var r=e.reactions;if(r!==null)for(var u=0;u<r.length;u++){var i=r[u];yt!=null&&yt.includes(e)||((i.f&Zt)!==0?Wr(i,t,!1):t===i&&(s?ta(i,ha):(i.f&At)!==0&&ta(i,Da),Cs(i)))}}function Yr(e){var v;var t=bt,s=It,r=jt,u=ze,i=Sa,h=yt,g=tt,k=Xt,m=e.f;bt=null,It=0,jt=null,Sa=(m&Lt)!==0&&(Xt||!Ra||ze===null),ze=(m&(_a|Oa))===0?e:null,yt=null,rr(e.ctx),Xt=!1,bs++,e.f|=Ns;try{var b=(0,e.fn)(),w=e.deps;if(bt!==null){var l;if(gs(e,It),w!==null&&It>0)for(w.length=It+bt.length,l=0;l<bt.length;l++)w[It+l]=bt[l];else e.deps=w=bt;if(!Sa)for(l=It;l<w.length;l++)((v=w[l]).reactions??(v.reactions=[])).push(e)}else w!==null&&It<w.length&&(gs(e,It),w.length=It);if(ja()&&jt!==null&&!Xt&&w!==null&&(e.f&(Zt|Da|ha))===0)for(l=0;l<jt.length;l++)Wr(jt[l],e);return u!==null&&(bs++,jt!==null&&(r===null?r=jt:r.push(...jt))),b}finally{bt=t,It=s,jt=r,ze=u,Sa=i,yt=h,rr(g),Xt=k,e.f^=Ns}}function ti(e,t){let s=t.reactions;if(s!==null){var r=so.call(s,e);if(r!==-1){var u=s.length-1;u===0?s=t.reactions=null:(s[r]=s[u],s.pop())}}s===null&&(t.f&Zt)!==0&&(bt===null||!bt.includes(t))&&(ta(t,Da),(t.f&(Lt|ps))===0&&(t.f^=ps),Dr(t),gs(t,0))}function gs(e,t){var s=e.deps;if(s!==null)for(var r=t;r<s.length;r++)ti(e,s[r])}function Ws(e){var t=e.f;if((t&xs)===0){ta(e,At);var s=He,r=tt,u=Ra;He=e,Ra=!0;try{(t&Ss)!==0?Yo(e):Br(e),zr(e);var i=Yr(e);e.teardown=typeof i=="function"?i:null,e.wv=Fr;var h=e.deps,g;ar&&xo&&e.f&ha}catch(k){Rs(k,e,s,r||e.ctx)}finally{Ra=u,He=s}}}function ai(){try{go()}catch(e){if(ms!==null)Rs(e,ms,null);else throw e}}function si(){var e=Ra;try{var t=0;for(Ra=!0;ds.length>0;){t++>1e3&&ai();var s=ds,r=s.length;ds=[];for(var u=0;u<r;u++){var i=oi(s[u]);ri(i)}}}finally{Ds=!1,Ra=e,ms=null,Ga.clear()}}function ri(e){var t=e.length;if(t!==0)for(var s=0;s<t;s++){var r=e[s];if((r.f&(xs|da))===0)try{os(r)&&(Ws(r),r.deps===null&&r.first===null&&r.nodes_start===null&&(r.teardown===null?Mr(r):r.fn=null))}catch(u){Rs(u,r,null,r.ctx)}}}function Cs(e){Ds||(Ds=!0,queueMicrotask(si));for(var t=ms=e;t.parent!==null;){t=t.parent;var s=t.f;if((s&(Oa|_a))!==0){if((s&At)===0)return;t.f^=At}}ds.push(t)}function oi(e){for(var t=[],s=e;s!==null;){var r=s.f,u=(r&(_a|Oa))!==0,i=u&&(r&At)!==0;if(!i&&(r&da)===0){if((r&xr)!==0)t.push(s);else if(u)s.f^=At;else{var h=ze;try{ze=s,os(s)&&Ws(s)}catch(m){Rs(m,s,null,s.ctx)}finally{ze=h}}var g=s.first;if(g!==null){s=g;continue}}var k=s.parent;for(s=s.next;s===null&&k!==null;)s=k.next,k=k.parent}return t}function a(e){var t=e.f,s=(t&Zt)!==0;if(ze!==null&&!Xt){if(!(yt!=null&&yt.includes(e))){var r=ze.deps;e.rv<bs&&(e.rv=bs,bt===null&&r!==null&&r[It]===e?It++:bt===null?bt=[e]:(!Sa||!bt.includes(e))&&bt.push(e))}}else if(s&&e.deps===null&&e.effects===null){var u=e,i=u.parent;i!==null&&(i.f&Lt)===0&&(u.f^=Lt)}return s&&(u=e,os(u)&&Ur(u)),rs&&Ga.has(e)?Ga.get(e):e.v}function xa(e){var t=Xt;try{return Xt=!0,e()}finally{Xt=t}}const ii=-7169;function ta(e,t){e.f=e.f&ii|t}const ni=["touchstart","touchmove"];function li(e){return ni.includes(e)}let cr=!1;function ci(){cr||(cr=!0,document.addEventListener("reset",e=>{Promise.resolve().then(()=>{var t;if(!e.defaultPrevented)for(const s of e.target.elements)(t=s.__on_r)==null||t.call(s)})},{capture:!0}))}function Ys(e){var t=ze,s=He;zt(null),ea(null);try{return e()}finally{zt(t),ea(s)}}function Ks(e,t,s,r=s){e.addEventListener(t,()=>Ys(s));const u=e.__on_r;u?e.__on_r=()=>{u(),r(!0)}:e.__on_r=()=>r(!0),ci()}const Kr=new Set,Us=new Set;function ui(e,t,s,r={}){function u(i){if(r.capture||Ha.call(t,i),!i.cancelBubble)return Ys(()=>s==null?void 0:s.call(this,i))}return e.startsWith("pointer")||e.startsWith("touch")||e==="wheel"?Es(()=>{t.addEventListener(e,u,r)}):t.addEventListener(e,u,r),u}function xt(e,t,s,r,u){var i={capture:r,passive:u},h=ui(e,t,s,i);(t===document.body||t===window||t===document)&&jr(()=>{t.removeEventListener(e,h,i)})}function aa(e){for(var t=0;t<e.length;t++)Kr.add(e[t]);for(var s of Us)s(e)}function Ha(e){var T;var t=this,s=t.ownerDocument,r=e.type,u=((T=e.composedPath)==null?void 0:T.call(e))||[],i=u[0]||e.target,h=0,g=e.__root;if(g){var k=u.indexOf(g);if(k!==-1&&(t===document||t===window)){e.__root=t;return}var m=u.indexOf(t);if(m===-1)return;k<=m&&(h=k)}if(i=u[h]||e.target,i!==t){ro(e,"currentTarget",{configurable:!0,get(){return i||s}});var b=ze,w=He;zt(null),ea(null);try{for(var l,v=[];i!==null;){var d=i.assignedSlot||i.parentNode||i.host||null;try{var p=i["__"+r];if(p!=null&&(!i.disabled||e.target===i))if(Bs(p)){var[_,...A]=p;_.apply(i,[e,...A])}else p.call(i,e)}catch(y){l?v.push(y):l=y}if(e.cancelBubble||d===t||d===null)break;i=d}if(l){for(let y of v)queueMicrotask(()=>{throw y});throw l}}finally{e.__root=t,delete e.currentTarget,zt(b),ea(w)}}}function di(e){var t=document.createElement("template");return t.innerHTML=e,t.content}function ws(e,t){var s=He;s.nodes_start===null&&(s.nodes_start=e,s.nodes_end=t)}function S(e,t){var s=(t&Do)!==0,r=(t&Uo)!==0,u,i=!e.startsWith("<!>");return()=>{u===void 0&&(u=di(i?e:"<!>"+e),s||(u=fs(u)));var h=r||Pr?document.importNode(u,!0):u.cloneNode(!0);if(s){var g=fs(h),k=h.lastChild;ws(g,k)}else ws(h,h);return h}}function ne(e=""){{var t=qs(e+"");return ws(t,t),t}}function Na(){var e=document.createDocumentFragment(),t=document.createComment(""),s=qs();return e.append(t,s),ws(t,s),e}function f(e,t){e!==null&&e.before(t)}let js=!0;function D(e,t){var s=t==null?"":typeof t=="object"?t+"":t;s!==(e.__t??(e.__t=e.nodeValue))&&(e.__t=s,e.nodeValue=s+"")}function vi(e,t){return pi(e,t)}const Pa=new Map;function pi(e,{target:t,anchor:s,props:r={},events:u,context:i,intro:h=!0}){Mo();var g=new Set,k=w=>{for(var l=0;l<w.length;l++){var v=w[l];if(!g.has(v)){g.add(v);var d=li(v);t.addEventListener(v,Ha,{passive:d});var p=Pa.get(v);p===void 0?(document.addEventListener(v,Ha,{passive:d}),Pa.set(v,1)):Pa.set(v,p+1)}}};k(Ms(Kr)),Us.add(k);var m=void 0,b=Wo(()=>{var w=s??t.appendChild(qs());return Ca(()=>{if(i){Pt({});var l=tt;l.c=i}u&&(r.$$events=u),js=h,m=e(w,r)||{},js=!0,i&&$t()}),()=>{var d;for(var l of g){t.removeEventListener(l,Ha);var v=Pa.get(l);--v===0?(document.removeEventListener(l,Ha),Pa.delete(l)):Pa.set(l,v)}Us.delete(k),w!==s&&((d=w.parentNode)==null||d.removeChild(w))}});return fi.set(m,b),m}let fi=new WeakMap;function $(e,t,[s,r]=[0,0]){var u=e,i=null,h=null,g=mt,k=s>0?as:0,m=!1;const b=(l,v=!0)=>{m=!0,w(v,l)},w=(l,v)=>{g!==(g=l)&&(g?(i?_s(i):v&&(i=Ca(()=>v(u))),h&&Ka(h,()=>{h=null})):(h?_s(h):v&&(h=Ca(()=>v(u,[s+1,r]))),i&&Ka(i,()=>{i=null})))};ss(()=>{m=!1,t(b),m||w(null,null)},k)}function _i(e,t,s){var r=e,u=mt,i,h=ja()?_o:Rr;ss(()=>{h(u,u=t())&&(i&&Ka(i),i=Ca(()=>s(r)))})}function gt(e,t){return t}function hi(e,t,s,r){for(var u=[],i=t.length,h=0;h<i;h++)Gs(t[h].e,u,!0);var g=i>0&&u.length===0&&s!==null;if(g){var k=s.parentNode;Ho(k),k.append(s),r.clear(),ka(e,t[0].prev,t[i-1].next)}Hr(u,()=>{for(var m=0;m<i;m++){var b=t[m];g||(r.delete(b.k),ka(e,b.prev,b.next)),pa(b.e,!g)}})}function wt(e,t,s,r,u,i=null){var h=e,g={flags:t,items:new Map,first:null},k=(t&Cr)!==0;if(k){var m=e;h=m.appendChild(qs())}var b=null,w=!1,l=Or(()=>{var v=s();return Bs(v)?v:v==null?[]:Ms(v)});ss(()=>{var v=a(l),d=v.length;w&&d===0||(w=d===0,mi(v,g,h,u,t,r,s),i!==null&&(d===0?b?_s(b):b=Ca(()=>i(h)):b!==null&&Ka(b,()=>{b=null})),a(l))})}function mi(e,t,s,r,u,i,h){var Q,ae,de,we;var g=(u&To)!==0,k=(u&(Js|Vs))!==0,m=e.length,b=t.items,w=t.first,l=w,v,d=null,p,_=[],A=[],T,y,q,I;if(g)for(I=0;I<m;I+=1)T=e[I],y=i(T,I),q=b.get(y),q!==void 0&&((Q=q.a)==null||Q.measure(),(p??(p=new Set)).add(q));for(I=0;I<m;I+=1){if(T=e[I],y=i(T,I),q=b.get(y),q===void 0){var se=l?l.e.nodes_start:s;d=gi(se,t,d,d===null?t.first:d.next,T,y,I,r,u,h),b.set(y,d),_=[],A=[],l=d.next;continue}if(k&&bi(q,T,I,u),(q.e.f&da)!==0&&(_s(q.e),g&&((ae=q.a)==null||ae.unfix(),(p??(p=new Set)).delete(q))),q!==l){if(v!==void 0&&v.has(q)){if(_.length<A.length){var E=A[0],J;d=E.prev;var le=_[0],re=_[_.length-1];for(J=0;J<_.length;J+=1)ur(_[J],E,s);for(J=0;J<A.length;J+=1)v.delete(A[J]);ka(t,le.prev,re.next),ka(t,d,le),ka(t,re,E),l=E,d=re,I-=1,_=[],A=[]}else v.delete(q),ur(q,l,s),ka(t,q.prev,q.next),ka(t,q,d===null?t.first:d.next),ka(t,d,q),d=q;continue}for(_=[],A=[];l!==null&&l.k!==y;)(l.e.f&da)===0&&(v??(v=new Set)).add(l),A.push(l),l=l.next;if(l===null)continue;q=l}_.push(q),d=q,l=q.next}if(l!==null||v!==void 0){for(var G=v===void 0?[]:Ms(v);l!==null;)(l.e.f&da)===0&&G.push(l),l=l.next;var Se=G.length;if(Se>0){var L=(u&Cr)!==0&&m===0?s:null;if(g){for(I=0;I<Se;I+=1)(de=G[I].a)==null||de.measure();for(I=0;I<Se;I+=1)(we=G[I].a)==null||we.fix()}hi(t,G,L,b)}}g&&Es(()=>{var Ce;if(p!==void 0)for(q of p)(Ce=q.a)==null||Ce.apply()}),He.first=t.first&&t.first.e,He.last=d&&d.e}function bi(e,t,s,r){(r&Js)!==0&&Os(e.v,t),(r&Vs)!==0?Os(e.i,s):e.i=s}function gi(e,t,s,r,u,i,h,g,k,m){var b=(k&Js)!==0,w=(k&Eo)===0,l=b?w?Ir(u):Wa(u):u,v=(k&Vs)===0?h:Wa(h),d={i:v,v:l,k:i,a:null,e:null,prev:s,next:r};try{return d.e=Ca(()=>g(e,l,v,m),Bo),d.e.prev=s&&s.e,d.e.next=r&&r.e,s===null?t.first=d:(s.next=d,s.e.next=d.e),r!==null&&(r.prev=d,r.e.prev=d.e),d}finally{}}function ur(e,t,s){for(var r=e.next?e.next.e.nodes_start:s,u=t?t.e.nodes_start:s,i=e.e.nodes_start;i!==r;){var h=Ts(i);u.before(i),i=h}}function ka(e,t,s){t===null?e.first=s:(t.next=s,t.e.next=s&&s.e),s!==null&&(s.prev=t,s.e.prev=t&&t.e)}function Ls(e,t,...s){var r=e,u=ca,i;ss(()=>{u!==(u=t())&&(i&&(pa(i),i=null),i=Ca(()=>u(r,...s)))},as)}const dr=[...` 	
\r\f \v\uFEFF`];function wi(e,t,s){var r=e==null?"":""+e;if(t&&(r=r?r+" "+t:t),s){for(var u in s)if(s[u])r=r?r+" "+u:u;else if(r.length)for(var i=u.length,h=0;(h=r.indexOf(u,h))>=0;){var g=h+i;(h===0||dr.includes(r[h-1]))&&(g===r.length||dr.includes(r[g]))?r=(h===0?"":r.substring(0,h))+r.substring(g+1):h=g}}return r===""?null:r}function yi(e,t){return e==null?null:String(e)}function Ve(e,t,s,r,u,i){var h=e.__className;if(h!==s){var g=wi(s,r,i);g==null?e.removeAttribute("class"):e.className=g,e.__className=s}else if(i&&u!==i)for(var k in i){var m=!!i[k];(u==null||m!==!!u[k])&&e.classList.toggle(k,m)}return i}function Qr(e,t,s,r){var u=e.__style;if(u!==t){var i=yi(t);i==null?e.removeAttribute("style"):e.style.cssText=i,e.__style=t}return r}const ki=Symbol("is custom element"),Si=Symbol("is html");function Le(e,t,s,r){var u=xi(e);u[t]!==(u[t]=s)&&(t==="loading"&&(e[fo]=s),s==null?e.removeAttribute(t):typeof s!="string"&&qi(e).includes(t)?e[t]=s:e.setAttribute(t,s))}function xi(e){return e.__attributes??(e.__attributes={[ki]:e.nodeName.includes("-"),[Si]:e.namespaceURI===jo})}var vr=new Map;function qi(e){var t=vr.get(e.nodeName);if(t)return t;vr.set(e.nodeName,t=[]);for(var s,r=e,u=Element.prototype;u!==r;){s=oo(r);for(var i in s)s[i].set&&t.push(i);r=Sr(r)}return t}const Ti=()=>performance.now(),ua={tick:e=>requestAnimationFrame(e),now:()=>Ti(),tasks:new Set};function Xr(){const e=ua.now();ua.tasks.forEach(t=>{t.c(e)||(ua.tasks.delete(t),t.f())}),ua.tasks.size!==0&&ua.tick(Xr)}function Ei(e){let t;return ua.tasks.size===0&&ua.tick(Xr),{promise:new Promise(s=>{ua.tasks.add(t={c:e,f:s})}),abort(){ua.tasks.delete(t)}}}function ns(e,t){Ys(()=>{e.dispatchEvent(new CustomEvent(t))})}function Ri(e){if(e==="float")return"cssFloat";if(e==="offset")return"cssOffset";if(e.startsWith("--"))return e;const t=e.split("-");return t.length===1?t[0]:t[0]+t.slice(1).map(s=>s[0].toUpperCase()+s.slice(1)).join("")}function pr(e){const t={},s=e.split(";");for(const r of s){const[u,i]=r.split(":");if(!u||i===void 0)break;const h=Ri(u.trim());t[h]=i.trim()}return t}const Ci=e=>e;function Qa(e,t,s,r){var u=(e&$o)!==0,i=(e&No)!==0,h=u&&i,g=(e&Oo)!==0,k=h?"both":u?"in":"out",m,b=t.inert,w=t.style.overflow,l,v;function d(){var y=ze,q=He;zt(null),ea(null);try{return m??(m=s()(t,(r==null?void 0:r())??{},{direction:k}))}finally{zt(y),ea(q)}}var p={is_global:g,in(){var y;if(t.inert=b,!u){v==null||v.abort(),(y=v==null?void 0:v.reset)==null||y.call(v);return}i||l==null||l.abort(),ns(t,"introstart"),l=zs(t,d(),v,1,()=>{ns(t,"introend"),l==null||l.abort(),l=m=void 0,t.style.overflow=w})},out(y){if(!i){y==null||y(),m=void 0;return}t.inert=!0,ns(t,"outrostart"),v=zs(t,d(),l,0,()=>{ns(t,"outroend"),y==null||y()})},stop:()=>{l==null||l.abort(),v==null||v.abort()}},_=He;if((_.transitions??(_.transitions=[])).push(p),u&&js){var A=g;if(!A){for(var T=_.parent;T&&(T.f&as)!==0;)for(;(T=T.parent)&&(T.f&Ss)===0;);A=!T||(T.f&qr)!==0}A&&za(()=>{xa(()=>p.in())})}}function zs(e,t,s,r,u){var i=r===1;if(lo(t)){var h,g=!1;return Es(()=>{if(!g){var _=t({direction:i?"in":"out"});h=zs(e,_,s,r,u)}}),{abort:()=>{g=!0,h==null||h.abort()},deactivate:()=>h.deactivate(),reset:()=>h.reset(),t:()=>h.t()}}if(s==null||s.deactivate(),!(t!=null&&t.duration))return u(),{abort:ca,deactivate:ca,reset:ca,t:()=>r};const{delay:k=0,css:m,tick:b,easing:w=Ci}=t;var l=[];if(i&&s===void 0&&(b&&b(0,1),m)){var v=pr(m(0,1));l.push(v,v)}var d=()=>1-r,p=e.animate(l,{duration:k});return p.onfinish=()=>{var _=(s==null?void 0:s.t())??1-r;s==null||s.abort();var A=r-_,T=t.duration*Math.abs(A),y=[];if(T>0){var q=!1;if(m)for(var I=Math.ceil(T/16.666666666666668),se=0;se<=I;se+=1){var E=_+A*w(se/I),J=pr(m(E,1-E));y.push(J),q||(q=J.overflow==="hidden")}q&&(e.style.overflow="hidden"),d=()=>{var le=p.currentTime;return _+A*w(le/T)},b&&Ei(()=>{if(p.playState!=="running")return!1;var le=d();return b(le,1-le),!0})}p=e.animate(y,{duration:T,fill:"forwards"}),p.onfinish=()=>{d=()=>r,b==null||b(r,1-r),u()}},{abort:()=>{p&&(p.cancel(),p.effect=null,p.onfinish=ca)},deactivate:()=>{u=ca},reset:()=>{r===0&&(b==null||b(1,0))},t:()=>d()}}function Qs(e,t,s=t){var r=ja();Ks(e,"input",u=>{var i=u?e.defaultValue:e.value;if(i=As(e)?Ps(i):i,s(i),r&&i!==(i=t())){var h=e.selectionStart,g=e.selectionEnd;e.value=i??"",g!==null&&(e.selectionStart=h,e.selectionEnd=Math.min(g,e.value.length))}}),xa(t)==null&&e.value&&s(As(e)?Ps(e.value):e.value),Fs(()=>{var u=t();As(e)&&u===Ps(e.value)||e.type==="date"&&!u&&!e.value||u!==e.value&&(e.value=u??"")})}function Ii(e,t,s=t){Ks(e,"change",r=>{var u=r?e.defaultChecked:e.checked;s(u)}),xa(t)==null&&s(e.checked),Fs(()=>{var r=t();e.checked=!!r})}function As(e){var t=e.type;return t==="number"||t==="range"}function Ps(e){return e===""?null:+e}function ys(e,t,s){if(e.multiple)return Pi(e,t);for(var r of e.options){var u=Va(r);if(zo(u,t)){r.selected=!0;return}}(!s||t!==void 0)&&(e.selectedIndex=-1)}function Zr(e,t){let s=!0;za(()=>{t&&ys(e,xa(t),s),s=!1;var r=new MutationObserver(()=>{var u=e.__value;ys(e,u)});return r.observe(e,{childList:!0,subtree:!0,attributes:!0,attributeFilter:["value"]}),()=>{r.disconnect()}})}function Ai(e,t,s=t){var r=!0;Ks(e,"change",u=>{var i=u?"[selected]":":checked",h;if(e.multiple)h=[].map.call(e.querySelectorAll(i),Va);else{var g=e.querySelector(i)??e.querySelector("option:not([disabled])");h=g&&Va(g)}s(h)}),za(()=>{var u=t();if(ys(e,u,r),r&&u===void 0){var i=e.querySelector(":checked");i!==null&&(u=Va(i),s(u))}e.__value=u,r=!1}),Zr(e)}function Pi(e,t){for(var s of e.options)s.selected=~t.indexOf(Va(s))}function Va(e){return"__value"in e?e.__value:e.value}function fr(e,t){return e===t||(e==null?void 0:e[Ea])===t}function _r(e={},t,s,r){return za(()=>{var u,i;return Fs(()=>{u=i,i=[],xa(()=>{e!==s(...i)&&(t(e,...i),u&&fr(s(...u),e)&&t(null,...u))})}),()=>{Es(()=>{i&&fr(s(...i),e)&&t(null,...i)})}}),e}let ls=!1;function $i(e){var t=ls;try{return ls=!1,[e(),ls]}finally{ls=t}}function hr(e){var t;return((t=e.ctx)==null?void 0:t.d)??!1}function ut(e,t,s,r){var se;var u=(s&Ro)!==0,i=!Ua||(s&Co)!==0,h=(s&Ao)!==0,g=(s&Po)!==0,k=!1,m;h?[m,k]=$i(()=>e[t]):m=e[t];var b=Ea in e||po in e,w=h&&(((se=$a(e,t))==null?void 0:se.set)??(b&&t in e&&(E=>e[t]=E)))||void 0,l=r,v=!0,d=!1,p=()=>(d=!0,v&&(v=!1,g?l=xa(r):l=r),l);m===void 0&&r!==void 0&&(w&&i&&wo(),m=p(),w&&w(m));var _;if(i)_=()=>{var E=e[t];return E===void 0?p():(v=!0,d=!1,E)};else{var A=(u?Ya:Or)(()=>e[t]);A.f|=uo,_=()=>{var E=a(A);return E!==void 0&&(l=void 0),E===void 0?l:E}}if((s&Io)===0)return _;if(w){var T=e.$$legacy;return function(E,J){return arguments.length>0?((!i||!J||T||k)&&w(J?_():E),E):_()}}var y=!1,q=Ir(m),I=Ya(()=>{var E=_(),J=a(q);return y?(y=!1,J):q.v=E});return h&&a(I),u||(I.equals=Hs),function(E,J){if(arguments.length>0){const le=J?a(I):i&&h?at(E):E;if(!I.equals(le)){if(y=!0,o(q,le),d&&l!==void 0&&(l=le),hr(I))return E;xa(()=>a(I))}return E}return hr(I)?I.v:a(I)}}function ma(e){tt===null&&Lo(),Ua&&tt.l!==null?Ni(tt).m.push(e):Lr(()=>{const t=xa(e);if(typeof t=="function")return t})}function Ni(e){var t=e.l;return t.u??(t.u={a:[],b:[],m:[]})}const Oi="5";var kr;typeof window<"u"&&((kr=window.__svelte??(window.__svelte={})).v??(kr.v=new Set)).add(Oi);var es,ts;class Di{constructor(){Is(this,es,x(at(window.location.pathname)));Is(this,ts,x(at(window.location.search)));window.addEventListener("popstate",()=>{this.pathname=window.location.pathname,this.search=window.location.search})}get pathname(){return a(Ma(this,es))}set pathname(t){o(Ma(this,es),t,!0)}get search(){return a(Ma(this,ts))}set search(t){o(Ma(this,ts),t,!0)}navigate(t,s={}){const r=new URL(t,window.location.origin);if(r.origin!==window.location.origin){window.location.href=t;return}s.replace?window.history.replaceState({},"",r.pathname+r.search+r.hash):window.history.pushState({},"",r.pathname+r.search+r.hash),this.pathname=r.pathname,this.search=r.search,window.scrollTo({top:0,behavior:"instant"})}get params(){return new URLSearchParams(this.search)}}es=new WeakMap,ts=new WeakMap;const be=new Di;function fa(){return localStorage.getItem("token")}function eo(e){localStorage.setItem("token",e)}function Xa(){localStorage.removeItem("token")}async function Je(e,t={}){const s=fa(),r=new Headers(t.headers||{});return s&&!r.has("Authorization")&&r.set("Authorization",s),fetch(e,{...t,headers:r})}function Fa(e){if(!e)return"Never";const t=new Date(e);return Number.isNaN(t.getTime())?e:t.toLocaleDateString(void 0,{year:"numeric",month:"short",day:"numeric"})}function mr(e){if(!e)return"Never";const t=new Date(e);return Number.isNaN(t.getTime())?e:t.toLocaleString(void 0,{year:"numeric",month:"short",day:"numeric",hour:"2-digit",minute:"2-digit"})}var Ui=S('<span class="btn-spinner svelte-oo3f4s" aria-hidden="true"></span>'),ji=S("<button><!> <!></button>");function te(e,t){let s=ut(t,"variant",3,"filled"),r=ut(t,"type",3,"button"),u=ut(t,"disabled",3,!1),i=ut(t,"loading",3,!1),h=ut(t,"fullWidth",3,!1);var g=ji();let k;g.__click=function(...l){var v;(v=t.onclick)==null||v.apply(this,l)};var m=c(g);Ls(m,()=>t.children);var b=n(m,2);{var w=l=>{var v=Ui();f(l,v)};$(b,l=>{i()&&l(w)})}Z(l=>{Le(g,"type",r()),k=Ve(g,1,`m3-btn m3-btn-${s()??""}`,"svelte-oo3f4s",k,l),g.disabled=u()||i()},[()=>({"full-width":h()})]),f(e,g)}aa(["click"]);var Li=S('<div class="helper error-text svelte-1v8te1k"> </div>'),zi=S('<div class="helper success-text svelte-1v8te1k"> </div>'),Bi=S('<div class="field-wrap svelte-1v8te1k"><div class="input-group svelte-1v8te1k"><input> <label class="svelte-1v8te1k"> </label></div> <!></div>');function et(e,t){Pt(t,!0);let s=ut(t,"type",3,"text"),r=ut(t,"value",15,""),u=ut(t,"error",3,""),i=ut(t,"success",3,""),h=ut(t,"required",3,!1),g=ut(t,"disabled",3,!1),k=ut(t,"placeholder",3," ");var m=Bi(),b=c(m),w=c(b);w.__input=function(...T){var y;(y=t.oninput)==null||y.apply(this,T)},w.__keydown=function(...T){var y;(y=t.onkeydown)==null||y.apply(this,T)};let l;var v=n(w,2),d=c(v),p=n(b,2);{var _=T=>{var y=Li(),q=c(y);Z(()=>D(q,u())),f(T,y)},A=(T,y)=>{{var q=I=>{var se=zi(),E=c(se);Z(()=>D(E,i())),f(I,se)};$(T,I=>{i()&&I(q)},y)}};$(p,T=>{u()?T(_):T(A,!1)})}Z(T=>{Le(w,"id",t.id),Le(w,"type",s()),w.required=h(),w.disabled=g(),Le(w,"maxlength",t.maxlength),Le(w,"autocomplete",t.autocomplete),Le(w,"placeholder",k()),l=Ve(w,1,"svelte-1v8te1k",null,l,T),Le(v,"for",t.id),D(d,t.label)},[()=>({error:!!u(),success:!!i()})]),Qs(w,r),f(e,m),$t()}aa(["input","keydown"]);function Mi(e,t,s,r,u,i){o(t,a(s),!0),o(r,""),o(u,"request"),o(i,"forgot")}var Hi=S('Your one ID for everything <span class="wordmark">JoshAtticus</span> & more',1),Ji=S('Signing in as <strong class="svelte-ki9vt1"> </strong>',1),Vi=S('<!> <div class="options-row svelte-ki9vt1"><label class="checkbox-label svelte-ki9vt1"><input type="checkbox" class="svelte-ki9vt1"> <span>Remember me</span></label> <button type="button" class="link-btn svelte-ki9vt1">Forgot password?</button></div>',1),Fi=e=>{e.preventDefault(),be.navigate("/signup")},Gi=S('<a href="/signup" class="svelte-ki9vt1">Create account</a> <!>',1),Wi=(e,t,s,r)=>{o(t,"email"),o(s,""),o(r,"")},Yi=S('<button type="button" class="link-btn svelte-ki9vt1">Switch account</button> <!>',1),Ki=S('<div class="brand-chip svelte-ki9vt1"><img src="/static/dist/logo.svg" alt="" class="brand-logo svelte-ki9vt1"> <span class="wordmark">JoshAtticusID</span></div> <h2 class="svelte-ki9vt1"> </h2> <p class="subtitle svelte-ki9vt1"><!></p> <form class="svelte-ki9vt1"><!> <div class="actions-row svelte-ki9vt1"><!></div></form>',1),Qi=(e,t)=>o(t,"login"),Xi=S(`<p class="subtitle svelte-ki9vt1">Enter your email address and we'll send you a 6-digit code to reset your password.</p> <form class="svelte-ki9vt1"><!> <div class="actions-row svelte-ki9vt1"><button type="button" class="link-btn svelte-ki9vt1">Back to sign in</button> <!></div></form>`,1),Zi=(e,t)=>o(t,"login"),en=S('<p class="subtitle svelte-ki9vt1">We sent a 6-digit reset code to <strong class="svelte-ki9vt1"> </strong>.</p> <form class="svelte-ki9vt1"><!> <!> <!> <div class="actions-row svelte-ki9vt1"><button type="button" class="link-btn svelte-ki9vt1">Back to sign in</button> <!></div></form>',1),tn=S('<div class="success-banner svelte-ki9vt1"><span class="material-symbols-rounded filled">check_circle</span> <div><strong>Password reset!</strong> <p class="svelte-ki9vt1">You can now sign in with your new password.</p></div></div> <!>',1),an=S('<div class="brand-chip svelte-ki9vt1"><span class="material-symbols-rounded" style="font-size: 18px;">lock_reset</span> <span>Account Recovery</span></div> <h2 class="svelte-ki9vt1">Reset password</h2> <!>',1),sn=S('<div class="auth-shell"><div class="auth-card svelte-ki9vt1"><!></div></div>');function br(e,t){Pt(t,!0);let s=x(!1),r=x("login"),u=x("email"),i=x(""),h=x(""),g=x(!1),k=x(""),m=x(""),b=x(!1),w=x("request"),l=x(""),v=x(""),d=x(""),p=x(""),_=x(""),A=x(!1);function T(){const re=be.params.get("next");if(re&&re.startsWith("/")&&!re.startsWith("//"))return re;if(re)try{const G=new URL(re);if(G.origin===window.location.origin)return G.pathname+G.search+G.hash}catch{}return"/dashboard"}ma(async()=>{document.title="Sign in - JoshAtticusID";const re=be.params.get("reason");if(re==="expired_token"||re==="invalid_token"){Xa(),o(s,!0);return}const G=fa();if(G)try{if((await fetch("/account/details",{headers:{Authorization:G}})).ok){be.navigate(T(),{replace:!0});return}Xa()}catch{}o(s,!0)});async function y(){if(o(k,""),!a(i).trim()){o(k,"Please enter your email address");return}o(b,!0);try{const re=await fetch("/account/exists",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({email:a(i).trim()})});if(re.ok)o(u,"password");else{const G=await re.json().catch(()=>({}));o(k,G.message||"Couldn't find your JoshAtticusID",!0)}}catch{o(k,"Network error. Please try again.")}finally{o(b,!1)}}async function q(re){if(re.preventDefault(),a(u)==="email"){await y();return}o(m,""),o(b,!0);try{const G=await fetch("/account/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({email:a(i).trim(),password:a(h),remember_me:a(g)})}),Se=await G.json().catch(()=>({}));G.ok&&Se.token?(eo(Se.token),be.navigate(T(),{replace:!0})):o(m,Se.message||"Invalid email or password",!0)}catch{o(m,"Network error. Please try again.")}finally{o(b,!1)}}async function I(){if(o(_,""),!a(l).trim()){o(_,"Please enter your email address");return}o(A,!0);try{const re=await fetch("/account/password-reset/request",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({email:a(l).trim()})}),G=await re.json().catch(()=>({}));re.ok?o(w,"verify"):o(_,G.message||"Could not send reset code",!0)}catch{o(_,"Network error. Please try again.")}finally{o(A,!1)}}async function se(re){if(re.preventDefault(),o(_,""),a(d)!==a(p)){o(_,"Passwords do not match");return}o(A,!0);try{const G=await fetch("/account/password-reset/complete",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({email:a(l).trim(),code:a(v).trim(),new_password:a(d)})}),Se=await G.json().catch(()=>({}));G.ok?o(w,"success"):o(_,Se.message||"Failed to reset password",!0)}catch{o(_,"Network error. Please try again.")}finally{o(A,!1)}}var E=Na(),J=me(E);{var le=re=>{var G=sn(),Se=c(G),L=c(Se);{var Q=de=>{var we=Ki(),Ce=n(me(we),2),Oe=c(Ce),je=n(Ce,2),ge=c(je);{var Ae=K=>{var P=Hi();f(K,P)},Pe=K=>{var P=Ji(),V=n(me(P)),M=c(V);Z(()=>D(M,a(i))),f(K,P)};$(ge,K=>{a(u)==="email"?K(Ae):K(Pe,!1)})}var Fe=n(je,2),Ee=c(Fe);{var j=K=>{et(K,{id:"email",label:"Email",type:"email",get error(){return a(k)},required:!0,autocomplete:"email",get value(){return a(i)},set value(P){o(i,P,!0)}})},z=K=>{var P=Vi(),V=me(P);et(V,{id:"password",label:"Password",type:"password",get error(){return a(m)},required:!0,autocomplete:"current-password",get value(){return a(h)},set value(X){o(h,X,!0)}});var M=n(V,2),N=c(M),R=c(N),O=n(N,2);O.__click=[Mi,l,i,_,w,r],Ii(R,()=>a(g),X=>o(g,X)),f(K,P)};$(Ee,K=>{a(u)==="email"?K(j):K(z,!1)})}var oe=n(Ee,2),Ie=c(oe);{var xe=K=>{var P=Gi(),V=me(P);V.__click=[Fi];var M=n(V,2);te(M,{type:"submit",get loading(){return a(b)},children:(N,R)=>{var O=ne("Next");f(N,O)},$$slots:{default:!0}}),f(K,P)},Ne=K=>{var P=Yi(),V=me(P);V.__click=[Wi,u,h,m];var M=n(V,2);te(M,{type:"submit",get loading(){return a(b)},children:(N,R)=>{var O=ne("Sign in");f(N,O)},$$slots:{default:!0}}),f(K,P)};$(Ie,K=>{a(u)==="email"?K(xe):K(Ne,!1)})}Z(()=>D(Oe,a(u)==="email"?"Sign in":"Welcome back")),xt("submit",Fe,q),f(de,we)},ae=de=>{var we=an(),Ce=n(me(we),4);{var Oe=ge=>{var Ae=Xi(),Pe=n(me(Ae),2),Fe=c(Pe);et(Fe,{id:"forgotEmail",label:"Email",type:"email",get error(){return a(_)},required:!0,get value(){return a(l)},set value(oe){o(l,oe,!0)}});var Ee=n(Fe,2),j=c(Ee);j.__click=[Qi,r];var z=n(j,2);te(z,{type:"submit",get loading(){return a(A)},children:(oe,Ie)=>{var xe=ne("Send code");f(oe,xe)},$$slots:{default:!0}}),xt("submit",Pe,oe=>{oe.preventDefault(),I()}),f(ge,Ae)},je=(ge,Ae)=>{{var Pe=Ee=>{var j=en(),z=me(j),oe=n(c(z)),Ie=c(oe),xe=n(z,2),Ne=c(xe);et(Ne,{id:"forgotCode",label:"6-digit Reset Code",maxlength:6,required:!0,get value(){return a(v)},set value(R){o(v,R,!0)}});var K=n(Ne,2);et(K,{id:"forgotNewPassword",label:"New Password",type:"password",required:!0,get value(){return a(d)},set value(R){o(d,R,!0)}});var P=n(K,2);et(P,{id:"forgotConfirmPassword",label:"Confirm New Password",type:"password",get error(){return a(_)},required:!0,get value(){return a(p)},set value(R){o(p,R,!0)}});var V=n(P,2),M=c(V);M.__click=[Zi,r];var N=n(M,2);te(N,{type:"submit",get loading(){return a(A)},children:(R,O)=>{var X=ne("Reset password");f(R,X)},$$slots:{default:!0}}),Z(()=>D(Ie,a(l))),xt("submit",xe,se),f(Ee,j)},Fe=Ee=>{var j=tn(),z=n(me(j),2);te(z,{fullWidth:!0,onclick:()=>{o(r,"login"),o(u,"email"),o(i,a(l),!0)},children:(oe,Ie)=>{var xe=ne("Return to sign in");f(oe,xe)},$$slots:{default:!0}}),f(Ee,j)};$(ge,Ee=>{a(w)==="verify"?Ee(Pe):Ee(Fe,!1)},Ae)}};$(Ce,ge=>{a(w)==="request"?ge(Oe):ge(je,!1)})}f(de,we)};$(L,de=>{a(r)==="login"?de(Q):de(ae,!1)})}f(re,G)};$(J,re=>{a(s)&&re(le)})}f(e,E),$t()}aa(["click"]);var rn=S('<span class="material-symbols-rounded" style="font-size: 16px;">check</span>'),on=S("<div><!></div>"),nn=S(`<h3 class="svelte-1m1i20e">What's your name?</h3> <!>`,1),ln=S(`<h3 class="svelte-1m1i20e">What's your email address?</h3> <!>`,1),cn=S('<h3 class="svelte-1m1i20e">Verify your email</h3> <p class="hint svelte-1m1i20e">We sent a 6-digit code to <strong> </strong></p> <!>',1),un=S(`<h3 class="svelte-1m1i20e">When's your birthday?</h3> <!>`,1),dn=S('<h3 class="svelte-1m1i20e">Create a strong password</h3> <!> <!>',1),vn=S('<p class="err-msg svelte-1m1i20e"> </p>'),pn=S('<h3 class="svelte-1m1i20e">Review your details</h3> <div class="review-list svelte-1m1i20e"><div class="review-item svelte-1m1i20e"><span class="review-label svelte-1m1i20e">Full Name</span> <span class="review-value svelte-1m1i20e"> </span></div> <div class="review-item svelte-1m1i20e"><span class="review-label svelte-1m1i20e">Email</span> <span class="review-value svelte-1m1i20e"> </span></div> <div class="review-item svelte-1m1i20e"><span class="review-label svelte-1m1i20e">Date of Birth</span> <span class="review-value svelte-1m1i20e"> </span></div></div> <!>',1),fn=e=>{e.preventDefault(),be.navigate("/")},_n=S('<a href="/" class="svelte-1m1i20e">Sign in instead</a>'),hn=S('<div class="auth-shell"><div class="signup-card svelte-1m1i20e"><div class="brand-chip svelte-1m1i20e"><img src="/static/dist/logo.svg" alt="" class="brand-logo svelte-1m1i20e"> <span class="wordmark">JoshAtticusID</span></div> <h2 class="svelte-1m1i20e">Create Account</h2> <div class="progress-bar svelte-1m1i20e"><div class="progress-track svelte-1m1i20e"></div> <div class="progress-fill svelte-1m1i20e"></div> <!></div> <form class="svelte-1m1i20e"><!> <div class="actions-row svelte-1m1i20e"><!> <!></div></form></div></div>');function mn(e,t){Pt(t,!0);const s=6;let r=x(1),u=x(""),i=x(""),h=x(""),g=x(""),k=x(""),m=x(""),b=x(""),w=x(!1),l=x(!1);ma(()=>{document.title="Create Account - JoshAtticusID"});async function v(){if(o(b,""),a(r)===1){if(!a(u).trim()){o(b,"Please enter your full name");return}o(r,2);return}if(a(r)===2){if(!a(i).trim()||!a(i).includes("@")){o(b,"Please enter a valid email address");return}o(l,!0);try{const L=await fetch("/account/send-verification",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({email:a(i).trim()})}),Q=await L.json().catch(()=>({}));L.ok?o(r,3):o(b,Q.message||"Could not send verification code",!0)}catch{o(b,"Network error. Please try again.")}finally{o(l,!1)}return}if(a(r)===3){if(a(h).trim().length!==6){o(b,"Please enter the 6-digit code");return}o(l,!0);try{const L=await fetch("/account/check-verification",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({email:a(i).trim(),code:a(h).trim()})}),Q=await L.json().catch(()=>({}));L.ok&&Q.valid?(o(w,!0),o(r,4)):o(b,Q.message||"Invalid verification code",!0)}catch{o(b,"Network error. Please try again.")}finally{o(l,!1)}return}if(a(r)===4){if(!a(g)){o(b,"Please enter your date of birth");return}const L=new Date(a(g)),Q=new Date;let ae=Q.getFullYear()-L.getFullYear();const de=Q.getMonth()-L.getMonth();if((de<0||de===0&&Q.getDate()<L.getDate())&&ae--,ae<13){o(b,"You must be at least 13 years old to sign up.");return}o(r,5);return}if(a(r)===5){if(a(k).length<8){o(b,"Password must be at least 8 characters long");return}if(a(k)!==a(m)){o(b,"Passwords do not match");return}o(r,6)}}async function d(L){if(L.preventDefault(),a(r)<s){await v();return}o(b,""),o(l,!0);try{const Q=await fetch("/account/create",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({full_name:a(u).trim(),email:a(i).trim(),verification_code:a(h).trim(),dob:a(g),password:a(k)})}),ae=await Q.json().catch(()=>({}));Q.ok&&ae.token?(eo(ae.token),be.navigate("/dashboard",{replace:!0})):o(b,ae.message||"Could not create account",!0)}catch{o(b,"Network error. Please try again.")}finally{o(l,!1)}}var p=hn(),_=c(p),A=n(c(_),4),T=n(c(A),2),y=n(T,2);wt(y,17,()=>Array(s),gt,(L,Q,ae)=>{var de=on();let we;var Ce=c(de);{var Oe=ge=>{var Ae=rn();f(ge,Ae)},je=ge=>{var Ae=ne();Ae.nodeValue=ae+1,f(ge,Ae)};$(Ce,ge=>{a(r)>ae+1?ge(Oe):ge(je,!1)})}Z(ge=>we=Ve(de,1,"progress-step svelte-1m1i20e",null,we,ge),[()=>({active:a(r)===ae+1,completed:a(r)>ae+1})]),f(L,de)});var q=n(A,2),I=c(q);{var se=L=>{var Q=nn(),ae=n(me(Q),2);et(ae,{id:"fullName",label:"Full Name",get error(){return a(b)},required:!0,get value(){return a(u)},set value(de){o(u,de,!0)}}),f(L,Q)},E=(L,Q)=>{{var ae=we=>{var Ce=ln(),Oe=n(me(Ce),2);et(Oe,{id:"email",label:"Email",type:"email",get error(){return a(b)},required:!0,get value(){return a(i)},set value(je){o(i,je,!0)}}),f(we,Ce)},de=(we,Ce)=>{{var Oe=ge=>{var Ae=cn(),Pe=n(me(Ae),2),Fe=n(c(Pe)),Ee=c(Fe),j=n(Pe,2);const z=ht(()=>a(w)?"Code verified!":"");et(j,{id:"code",label:"Verification Code",maxlength:6,get error(){return a(b)},get success(){return a(z)},required:!0,get value(){return a(h)},set value(oe){o(h,oe,!0)}}),Z(()=>D(Ee,a(i))),f(ge,Ae)},je=(ge,Ae)=>{{var Pe=Ee=>{var j=un(),z=n(me(j),2);et(z,{id:"dob",label:"Date of Birth",type:"date",get error(){return a(b)},required:!0,get value(){return a(g)},set value(oe){o(g,oe,!0)}}),f(Ee,j)},Fe=(Ee,j)=>{{var z=Ie=>{var xe=dn(),Ne=n(me(xe),2);et(Ne,{id:"password",label:"Password",type:"password",required:!0,get value(){return a(k)},set value(P){o(k,P,!0)}});var K=n(Ne,2);et(K,{id:"confirmPassword",label:"Confirm Password",type:"password",get error(){return a(b)},required:!0,get value(){return a(m)},set value(P){o(m,P,!0)}}),f(Ie,xe)},oe=Ie=>{var xe=pn(),Ne=n(me(xe),2),K=c(Ne),P=n(c(K),2),V=c(P),M=n(K,2),N=n(c(M),2),R=c(N),O=n(M,2),X=n(c(O),2),ee=c(X),fe=n(Ne,2);{var Re=pe=>{var ye=vn(),qe=c(ye);Z(()=>D(qe,a(b))),f(pe,ye)};$(fe,pe=>{a(b)&&pe(Re)})}Z(()=>{D(V,a(u)),D(R,a(i)),D(ee,a(g))}),f(Ie,xe)};$(Ee,Ie=>{a(r)===5?Ie(z):Ie(oe,!1)},j)}};$(ge,Ee=>{a(r)===4?Ee(Pe):Ee(Fe,!1)},Ae)}};$(we,ge=>{a(r)===3?ge(Oe):ge(je,!1)},Ce)}};$(L,we=>{a(r)===2?we(ae):we(de,!1)},Q)}};$(I,L=>{a(r)===1?L(se):L(E,!1)})}var J=n(I,2),le=c(J);{var re=L=>{te(L,{variant:"tonal",onclick:()=>{o(b,""),o(r,a(r)-1)},children:(Q,ae)=>{var de=ne("Back");f(Q,de)},$$slots:{default:!0}})},G=L=>{var Q=_n();Q.__click=[fn],f(L,Q)};$(le,L=>{a(r)>1?L(re):L(G,!1)})}var Se=n(le,2);te(Se,{type:"submit",get loading(){return a(l)},children:(L,Q)=>{var ae=ne();Z(()=>D(ae,a(r)===s?"Create Account":"Next")),f(L,ae)},$$slots:{default:!0}}),Z(()=>Qr(T,`width: ${(a(r)-1)/(s-1)*100}%`)),xt("submit",q,d),f(e,p),$t()}aa(["click"]);qo();var bn=S('<span class="verified-badge svelte-zih7tw" title="This app has been verified to be official and safe"><span class="material-symbols-rounded filled" style="font-size: 18px;">verified</span></span>');function is(e){var t=bn();f(e,t)}var gn=S('<div class="auth-card svelte-14vs459"><h2 class="svelte-14vs459">Sign in</h2> <p class="subtitle svelte-14vs459">Finishing up sign-in...</p></div>'),wn=S(`<div class="auth-card svelte-14vs459"><h2 class="svelte-14vs459">Couldn't sign in</h2> <p class="subtitle svelte-14vs459"> </p> <div class="actions-row svelte-14vs459"><!></div></div>`),yn=S('<h2 class="svelte-14vs459"> </h2> <p class="subtitle svelte-14vs459">This application has access to your JoshAtticusID.</p>',1),kn=S('<h2 class="svelte-14vs459">Authorize Application</h2> <p class="subtitle svelte-14vs459">The application <strong class="svelte-14vs459"> <!></strong> is requesting access to your JoshAtticusID.</p>',1),Sn=S('<div class="scope-item svelte-14vs459"><span class="material-symbols-rounded filled check-icon svelte-14vs459">check_circle</span> <span> </span></div>'),xn=S('<div class="auth-card svelte-14vs459"><div class="brand-chip svelte-14vs459"><img src="/static/dist/logo.svg" alt="" class="brand-logo svelte-14vs459"> <span class="wordmark">JoshAtticusID</span></div> <!> <div class="scope-box svelte-14vs459"><h3 class="svelte-14vs459">This app will be able to:</h3> <div class="scope-list svelte-14vs459"></div></div> <div class="actions-row svelte-14vs459"><!> <!></div></div>'),qn=S('<div class="auth-shell"><!></div>');function Tn(e,t){Pt(t,!0);let s=x("loading"),r=x(""),u=x(!1),i=x(""),h=x(!1),g=x(at([]));function k(){const v=fa();if(!v){be.navigate(`/?reason=invalid_token&next=${encodeURIComponent(window.location.href)}`,{replace:!0});return}const d=be.params,p=document.createElement("form");p.method="POST",p.action="/oauth/authorize";const _={client_id:d.get("client_id"),scope:d.get("scope"),redirect_uri:d.get("redirect_uri"),state:d.get("state"),code_challenge:d.get("code_challenge"),code_challenge_method:d.get("code_challenge_method"),token:v};for(const[A,T]of Object.entries(_)){if(T===null)continue;const y=document.createElement("input");y.type="hidden",y.name=A,y.value=T,p.appendChild(y)}document.body.appendChild(p),p.submit()}ma(async()=>{document.title="Authorize Application - JoshAtticusID";const v=fa();if(!v){be.navigate(`/?reason=invalid_token&next=${encodeURIComponent(window.location.href)}`,{replace:!0});return}try{if(!(await fetch("/account/details",{headers:{Authorization:v}})).ok){Xa(),be.navigate(`/?reason=expired_token&next=${encodeURIComponent(window.location.href)}`,{replace:!0});return}const p=be.params,_=p.get("client_id")||"",A=p.get("scope")||"",T=await fetch(`/oauth/check-authorization?client_id=${encodeURIComponent(_)}&scope=${encodeURIComponent(A)}`,{headers:{Authorization:v}});if(T.ok){const E=await T.json();if(E.authorized&&!E.requires_consent){o(s,"redirecting"),k();return}E.authorized&&E.requires_consent&&o(u,!0)}const y=await fetch(`/oauth/app-info?client_id=${encodeURIComponent(_)}`),q=await y.json();if(!y.ok){o(r,q.error_description||"This application is not available.",!0),o(s,"error");return}o(i,q.name||"",!0),o(h,!!q.verified,!0);const I=A.split(" ").filter(E=>E.trim()!==""&&E.trim()!=="profile");if(I.includes("openid"))for(const E of["name","email","dob","profile_picture"])I.includes(E)||I.push(E);const se=q.scope_descriptions||{};o(g,I.map(E=>({key:E,label:se[E]||E})),!0),o(s,"ready")}catch{o(r,"An error occurred while loading application details. Please try again."),o(s,"error")}});var m=qn(),b=c(m);{var w=v=>{var d=gn();f(v,d)},l=(v,d)=>{{var p=A=>{var T=wn(),y=n(c(T),2),q=c(y),I=n(y,2),se=c(I);te(se,{variant:"tonal",onclick:()=>window.history.back(),children:(E,J)=>{var le=ne("Go back");f(E,le)},$$slots:{default:!0}}),Z(()=>D(q,a(r))),f(A,T)},_=(A,T)=>{{var y=q=>{var I=xn(),se=n(c(I),2);{var E=Q=>{var ae=yn(),de=me(ae),we=c(de);Z(()=>D(we,`You're signing back into ${a(i)??""}`)),f(Q,ae)},J=Q=>{var ae=kn(),de=n(me(ae),2),we=n(c(de)),Ce=c(we),Oe=n(Ce);{var je=ge=>{is(ge)};$(Oe,ge=>{a(h)&&ge(je)})}Z(()=>D(Ce,a(i))),f(Q,ae)};$(se,Q=>{a(u)?Q(E):Q(J,!1)})}var le=n(se,2),re=n(c(le),2);wt(re,21,()=>a(g),gt,(Q,ae)=>{var de=Sn(),we=n(c(de),2),Ce=c(we);Z(()=>D(Ce,a(ae).label)),f(Q,de)});var G=n(le,2),Se=c(G);te(Se,{variant:"tonal",onclick:()=>window.history.back(),children:(Q,ae)=>{var de=ne("Cancel");f(Q,de)},$$slots:{default:!0}});var L=n(Se,2);te(L,{variant:"filled",onclick:k,children:(Q,ae)=>{var de=ne("Authorize");f(Q,de)},$$slots:{default:!0}}),f(q,I)};$(A,q=>{a(s)==="ready"&&q(y)},T)}};$(v,A=>{a(s)==="error"?A(p):A(_,!1)},d)}};$(b,v=>{a(s)==="redirecting"?v(w):v(l,!1)})}f(e,m),$t()}const En=e=>e;function Rn(e){const t=e-1;return t*t*t+1}function to(e,{delay:t=0,duration:s=400,easing:r=En}={}){const u=+getComputedStyle(e).opacity;return{delay:t,duration:s,easing:r,css:i=>`opacity: ${i*u}`}}function Cn(e,{delay:t=0,duration:s=400,easing:r=Rn,start:u=0,opacity:i=0}={}){const h=getComputedStyle(e),g=+h.opacity,k=h.transform==="none"?"":h.transform,m=1-u,b=g*(1-i);return{delay:t,duration:s,easing:r,css:(w,l)=>`
			transform: ${k} scale(${1-m*l});
			opacity: ${g-b*l}
		`}}function In(e){return e&&e.__esModule&&Object.prototype.hasOwnProperty.call(e,"default")?e.default:e}var Ja={exports:{}},An=Ja.exports,gr;function Pn(){return gr||(gr=1,(function(e,t){(function(s,r){var u="1.0.39",i="",h="?",g="function",k="undefined",m="object",b="string",w="major",l="model",v="name",d="type",p="vendor",_="version",A="architecture",T="console",y="mobile",q="tablet",I="smarttv",se="wearable",E="embedded",J=500,le="Amazon",re="Apple",G="ASUS",Se="BlackBerry",L="Browser",Q="Chrome",ae="Edge",de="Firefox",we="Google",Ce="Huawei",Oe="LG",je="Microsoft",ge="Motorola",Ae="Opera",Pe="Samsung",Fe="Sharp",Ee="Sony",j="Xiaomi",z="Zebra",oe="Facebook",Ie="Chromium OS",xe="Mac OS",Ne=" Browser",K=function(ie,U){var B={};for(var ve in ie)U[ve]&&U[ve].length%2===0?B[ve]=U[ve].concat(ie[ve]):B[ve]=ie[ve];return B},P=function(ie){for(var U={},B=0;B<ie.length;B++)U[ie[B].toUpperCase()]=ie[B];return U},V=function(ie,U){return typeof ie===b?M(U).indexOf(M(ie))!==-1:!1},M=function(ie){return ie.toLowerCase()},N=function(ie){return typeof ie===b?ie.replace(/[^\d\.]/g,i).split(".")[0]:r},R=function(ie,U){if(typeof ie===b)return ie=ie.replace(/^\s\s*/,i),typeof U===k?ie:ie.substring(0,J)},O=function(ie,U){for(var B=0,ve,F,Te,W,C,H;B<U.length&&!C;){var ce=U[B],Y=U[B+1];for(ve=F=0;ve<ce.length&&!C&&ce[ve];)if(C=ce[ve++].exec(ie),C)for(Te=0;Te<Y.length;Te++)H=C[++F],W=Y[Te],typeof W===m&&W.length>0?W.length===2?typeof W[1]==g?this[W[0]]=W[1].call(this,H):this[W[0]]=W[1]:W.length===3?typeof W[1]===g&&!(W[1].exec&&W[1].test)?this[W[0]]=H?W[1].call(this,H,W[2]):r:this[W[0]]=H?H.replace(W[1],W[2]):r:W.length===4&&(this[W[0]]=H?W[3].call(this,H.replace(W[1],W[2])):r):this[W]=H||r;B+=2}},X=function(ie,U){for(var B in U)if(typeof U[B]===m&&U[B].length>0){for(var ve=0;ve<U[B].length;ve++)if(V(U[B][ve],ie))return B===h?r:B}else if(V(U[B],ie))return B===h?r:B;return U.hasOwnProperty("*")?U["*"]:ie},ee={"1.0":"/8","1.2":"/1","1.3":"/3","2.0":"/412","2.0.2":"/416","2.0.3":"/417","2.0.4":"/419","?":"/"},fe={ME:"4.90","NT 3.11":"NT3.51","NT 4.0":"NT4.0",2e3:"NT 5.0",XP:["NT 5.1","NT 5.2"],Vista:"NT 6.0",7:"NT 6.1",8:"NT 6.2","8.1":"NT 6.3",10:["NT 6.4","NT 10.0"],RT:"ARM"},Re={browser:[[/\b(?:crmo|crios)\/([\w\.]+)/i],[_,[v,"Chrome"]],[/edg(?:e|ios|a)?\/([\w\.]+)/i],[_,[v,"Edge"]],[/(opera mini)\/([-\w\.]+)/i,/(opera [mobiletab]{3,6})\b.+version\/([-\w\.]+)/i,/(opera)(?:.+version\/|[\/ ]+)([\w\.]+)/i],[v,_],[/opios[\/ ]+([\w\.]+)/i],[_,[v,Ae+" Mini"]],[/\bop(?:rg)?x\/([\w\.]+)/i],[_,[v,Ae+" GX"]],[/\bopr\/([\w\.]+)/i],[_,[v,Ae]],[/\bb[ai]*d(?:uhd|[ub]*[aekoprswx]{5,6})[\/ ]?([\w\.]+)/i],[_,[v,"Baidu"]],[/(kindle)\/([\w\.]+)/i,/(lunascape|maxthon|netfront|jasmine|blazer|sleipnir)[\/ ]?([\w\.]*)/i,/(avant|iemobile|slim)\s?(?:browser)?[\/ ]?([\w\.]*)/i,/(?:ms|\()(ie) ([\w\.]+)/i,/(flock|rockmelt|midori|epiphany|silk|skyfire|ovibrowser|bolt|iron|vivaldi|iridium|phantomjs|bowser|qupzilla|falkon|rekonq|puffin|brave|whale(?!.+naver)|qqbrowserlite|duckduckgo|klar|helio)\/([-\w\.]+)/i,/(heytap|ovi)browser\/([\d\.]+)/i,/(weibo)__([\d\.]+)/i],[v,_],[/quark(?:pc)?\/([-\w\.]+)/i],[_,[v,"Quark"]],[/\bddg\/([\w\.]+)/i],[_,[v,"DuckDuckGo"]],[/(?:\buc? ?browser|(?:juc.+)ucweb)[\/ ]?([\w\.]+)/i],[_,[v,"UC"+L]],[/microm.+\bqbcore\/([\w\.]+)/i,/\bqbcore\/([\w\.]+).+microm/i,/micromessenger\/([\w\.]+)/i],[_,[v,"WeChat"]],[/konqueror\/([\w\.]+)/i],[_,[v,"Konqueror"]],[/trident.+rv[: ]([\w\.]{1,9})\b.+like gecko/i],[_,[v,"IE"]],[/ya(?:search)?browser\/([\w\.]+)/i],[_,[v,"Yandex"]],[/slbrowser\/([\w\.]+)/i],[_,[v,"Smart Lenovo "+L]],[/(avast|avg)\/([\w\.]+)/i],[[v,/(.+)/,"$1 Secure "+L],_],[/\bfocus\/([\w\.]+)/i],[_,[v,de+" Focus"]],[/\bopt\/([\w\.]+)/i],[_,[v,Ae+" Touch"]],[/coc_coc\w+\/([\w\.]+)/i],[_,[v,"Coc Coc"]],[/dolfin\/([\w\.]+)/i],[_,[v,"Dolphin"]],[/coast\/([\w\.]+)/i],[_,[v,Ae+" Coast"]],[/miuibrowser\/([\w\.]+)/i],[_,[v,"MIUI "+L]],[/fxios\/([-\w\.]+)/i],[_,[v,de]],[/\bqihu|(qi?ho?o?|360)browser/i],[[v,"360"+Ne]],[/\b(qq)\/([\w\.]+)/i],[[v,/(.+)/,"$1Browser"],_],[/(oculus|sailfish|huawei|vivo|pico)browser\/([\w\.]+)/i],[[v,/(.+)/,"$1"+Ne],_],[/samsungbrowser\/([\w\.]+)/i],[_,[v,Pe+" Internet"]],[/(comodo_dragon)\/([\w\.]+)/i],[[v,/_/g," "],_],[/metasr[\/ ]?([\d\.]+)/i],[_,[v,"Sogou Explorer"]],[/(sogou)mo\w+\/([\d\.]+)/i],[[v,"Sogou Mobile"],_],[/(electron)\/([\w\.]+) safari/i,/(tesla)(?: qtcarbrowser|\/(20\d\d\.[-\w\.]+))/i,/m?(qqbrowser|2345Explorer)[\/ ]?([\w\.]+)/i],[v,_],[/(lbbrowser|rekonq)/i,/\[(linkedin)app\]/i],[v],[/((?:fban\/fbios|fb_iab\/fb4a)(?!.+fbav)|;fbav\/([\w\.]+);)/i],[[v,oe],_],[/(Klarna)\/([\w\.]+)/i,/(kakao(?:talk|story))[\/ ]([\w\.]+)/i,/(naver)\(.*?(\d+\.[\w\.]+).*\)/i,/safari (line)\/([\w\.]+)/i,/\b(line)\/([\w\.]+)\/iab/i,/(alipay)client\/([\w\.]+)/i,/(twitter)(?:and| f.+e\/([\w\.]+))/i,/(chromium|instagram|snapchat)[\/ ]([-\w\.]+)/i],[v,_],[/\bgsa\/([\w\.]+) .*safari\//i],[_,[v,"GSA"]],[/musical_ly(?:.+app_?version\/|_)([\w\.]+)/i],[_,[v,"TikTok"]],[/headlesschrome(?:\/([\w\.]+)| )/i],[_,[v,Q+" Headless"]],[/ wv\).+(chrome)\/([\w\.]+)/i],[[v,Q+" WebView"],_],[/droid.+ version\/([\w\.]+)\b.+(?:mobile safari|safari)/i],[_,[v,"Android "+L]],[/(chrome|omniweb|arora|[tizenoka]{5} ?browser)\/v?([\w\.]+)/i],[v,_],[/version\/([\w\.\,]+) .*mobile\/\w+ (safari)/i],[_,[v,"Mobile Safari"]],[/version\/([\w(\.|\,)]+) .*(mobile ?safari|safari)/i],[_,v],[/webkit.+?(mobile ?safari|safari)(\/[\w\.]+)/i],[v,[_,X,ee]],[/(webkit|khtml)\/([\w\.]+)/i],[v,_],[/(navigator|netscape\d?)\/([-\w\.]+)/i],[[v,"Netscape"],_],[/(wolvic)\/([\w\.]+)/i],[v,_],[/mobile vr; rv:([\w\.]+)\).+firefox/i],[_,[v,de+" Reality"]],[/ekiohf.+(flow)\/([\w\.]+)/i,/(swiftfox)/i,/(icedragon|iceweasel|camino|chimera|fennec|maemo browser|minimo|conkeror)[\/ ]?([\w\.\+]+)/i,/(seamonkey|k-meleon|icecat|iceape|firebird|phoenix|palemoon|basilisk|waterfox)\/([-\w\.]+)$/i,/(firefox)\/([\w\.]+)/i,/(mozilla)\/([\w\.]+) .+rv\:.+gecko\/\d+/i,/(polaris|lynx|dillo|icab|doris|amaya|w3m|netsurf|obigo|mosaic|(?:go|ice|up)[\. ]?browser)[-\/ ]?v?([\w\.]+)/i,/(links) \(([\w\.]+)/i],[v,[_,/_/g,"."]],[/(cobalt)\/([\w\.]+)/i],[v,[_,/master.|lts./,""]]],cpu:[[/(?:(amd|x(?:(?:86|64)[-_])?|wow|win)64)[;\)]/i],[[A,"amd64"]],[/(ia32(?=;))/i],[[A,M]],[/((?:i[346]|x)86)[;\)]/i],[[A,"ia32"]],[/\b(aarch64|arm(v?8e?l?|_?64))\b/i],[[A,"arm64"]],[/\b(arm(?:v[67])?ht?n?[fl]p?)\b/i],[[A,"armhf"]],[/windows (ce|mobile); ppc;/i],[[A,"arm"]],[/((?:ppc|powerpc)(?:64)?)(?: mac|;|\))/i],[[A,/ower/,i,M]],[/(sun4\w)[;\)]/i],[[A,"sparc"]],[/((?:avr32|ia64(?=;))|68k(?=\))|\barm(?=v(?:[1-7]|[5-7]1)l?|;|eabi)|(?=atmel )avr|(?:irix|mips|sparc)(?:64)?\b|pa-risc)/i],[[A,M]]],device:[[/\b(sch-i[89]0\d|shw-m380s|sm-[ptx]\w{2,4}|gt-[pn]\d{2,4}|sgh-t8[56]9|nexus 10)/i],[l,[p,Pe],[d,q]],[/\b((?:s[cgp]h|gt|sm)-(?![lr])\w+|sc[g-]?[\d]+a?|galaxy nexus)/i,/samsung[- ]((?!sm-[lr])[-\w]+)/i,/sec-(sgh\w+)/i],[l,[p,Pe],[d,y]],[/(?:\/|\()(ip(?:hone|od)[\w, ]*)(?:\/|;)/i],[l,[p,re],[d,y]],[/\((ipad);[-\w\),; ]+apple/i,/applecoremedia\/[\w\.]+ \((ipad)/i,/\b(ipad)\d\d?,\d\d?[;\]].+ios/i],[l,[p,re],[d,q]],[/(macintosh);/i],[l,[p,re]],[/\b(sh-?[altvz]?\d\d[a-ekm]?)/i],[l,[p,Fe],[d,y]],[/\b((?:ag[rs][23]?|bah2?|sht?|btv)-a?[lw]\d{2})\b(?!.+d\/s)/i],[l,[p,Ce],[d,q]],[/(?:huawei|honor)([-\w ]+)[;\)]/i,/\b(nexus 6p|\w{2,4}e?-[atu]?[ln][\dx][012359c][adn]?)\b(?!.+d\/s)/i],[l,[p,Ce],[d,y]],[/\b(poco[\w ]+|m2\d{3}j\d\d[a-z]{2})(?: bui|\))/i,/\b; (\w+) build\/hm\1/i,/\b(hm[-_ ]?note?[_ ]?(?:\d\w)?) bui/i,/\b(redmi[\-_ ]?(?:note|k)?[\w_ ]+)(?: bui|\))/i,/oid[^\)]+; (m?[12][0-389][01]\w{3,6}[c-y])( bui|; wv|\))/i,/\b(mi[-_ ]?(?:a\d|one|one[_ ]plus|note lte|max|cc)?[_ ]?(?:\d?\w?)[_ ]?(?:plus|se|lite|pro)?)(?: bui|\))/i],[[l,/_/g," "],[p,j],[d,y]],[/oid[^\)]+; (2\d{4}(283|rpbf)[cgl])( bui|\))/i,/\b(mi[-_ ]?(?:pad)(?:[\w_ ]+))(?: bui|\))/i],[[l,/_/g," "],[p,j],[d,q]],[/; (\w+) bui.+ oppo/i,/\b(cph[12]\d{3}|p(?:af|c[al]|d\w|e[ar])[mt]\d0|x9007|a101op)\b/i],[l,[p,"OPPO"],[d,y]],[/\b(opd2\d{3}a?) bui/i],[l,[p,"OPPO"],[d,q]],[/vivo (\w+)(?: bui|\))/i,/\b(v[12]\d{3}\w?[at])(?: bui|;)/i],[l,[p,"Vivo"],[d,y]],[/\b(rmx[1-3]\d{3})(?: bui|;|\))/i],[l,[p,"Realme"],[d,y]],[/\b(milestone|droid(?:[2-4x]| (?:bionic|x2|pro|razr))?:?( 4g)?)\b[\w ]+build\//i,/\bmot(?:orola)?[- ](\w*)/i,/((?:moto[\w\(\) ]+|xt\d{3,4}|nexus 6)(?= bui|\)))/i],[l,[p,ge],[d,y]],[/\b(mz60\d|xoom[2 ]{0,2}) build\//i],[l,[p,ge],[d,q]],[/((?=lg)?[vl]k\-?\d{3}) bui| 3\.[-\w; ]{10}lg?-([06cv9]{3,4})/i],[l,[p,Oe],[d,q]],[/(lm(?:-?f100[nv]?|-[\w\.]+)(?= bui|\))|nexus [45])/i,/\blg[-e;\/ ]+((?!browser|netcast|android tv)\w+)/i,/\blg-?([\d\w]+) bui/i],[l,[p,Oe],[d,y]],[/(ideatab[-\w ]+)/i,/lenovo ?(s[56]000[-\w]+|tab(?:[\w ]+)|yt[-\d\w]{6}|tb[-\d\w]{6})/i],[l,[p,"Lenovo"],[d,q]],[/(?:maemo|nokia).*(n900|lumia \d+)/i,/nokia[-_ ]?([-\w\.]*)/i],[[l,/_/g," "],[p,"Nokia"],[d,y]],[/(pixel c)\b/i],[l,[p,we],[d,q]],[/droid.+; (pixel[\daxl ]{0,6})(?: bui|\))/i],[l,[p,we],[d,y]],[/droid.+ (a?\d[0-2]{2}so|[c-g]\d{4}|so[-gl]\w+|xq-a\w[4-7][12])(?= bui|\).+chrome\/(?![1-6]{0,1}\d\.))/i],[l,[p,Ee],[d,y]],[/sony tablet [ps]/i,/\b(?:sony)?sgp\w+(?: bui|\))/i],[[l,"Xperia Tablet"],[p,Ee],[d,q]],[/ (kb2005|in20[12]5|be20[12][59])\b/i,/(?:one)?(?:plus)? (a\d0\d\d)(?: b|\))/i],[l,[p,"OnePlus"],[d,y]],[/(alexa)webm/i,/(kf[a-z]{2}wi|aeo(?!bc)\w\w)( bui|\))/i,/(kf[a-z]+)( bui|\)).+silk\//i],[l,[p,le],[d,q]],[/((?:sd|kf)[0349hijorstuw]+)( bui|\)).+silk\//i],[[l,/(.+)/g,"Fire Phone $1"],[p,le],[d,y]],[/(playbook);[-\w\),; ]+(rim)/i],[l,p,[d,q]],[/\b((?:bb[a-f]|st[hv])100-\d)/i,/\(bb10; (\w+)/i],[l,[p,Se],[d,y]],[/(?:\b|asus_)(transfo[prime ]{4,10} \w+|eeepc|slider \w+|nexus 7|padfone|p00[cj])/i],[l,[p,G],[d,q]],[/ (z[bes]6[027][012][km][ls]|zenfone \d\w?)\b/i],[l,[p,G],[d,y]],[/(nexus 9)/i],[l,[p,"HTC"],[d,q]],[/(htc)[-;_ ]{1,2}([\w ]+(?=\)| bui)|\w+)/i,/(zte)[- ]([\w ]+?)(?: bui|\/|\))/i,/(alcatel|geeksphone|nexian|panasonic(?!(?:;|\.))|sony(?!-bra))[-_ ]?([-\w]*)/i],[p,[l,/_/g," "],[d,y]],[/droid [\w\.]+; ((?:8[14]9[16]|9(?:0(?:48|60|8[01])|1(?:3[27]|66)|2(?:6[69]|9[56])|466))[gqswx])\w*(\)| bui)/i],[l,[p,"TCL"],[d,q]],[/(itel) ((\w+))/i],[[p,M],l,[d,X,{tablet:["p10001l","w7001"],"*":"mobile"}]],[/droid.+; ([ab][1-7]-?[0178a]\d\d?)/i],[l,[p,"Acer"],[d,q]],[/droid.+; (m[1-5] note) bui/i,/\bmz-([-\w]{2,})/i],[l,[p,"Meizu"],[d,y]],[/; ((?:power )?armor(?:[\w ]{0,8}))(?: bui|\))/i],[l,[p,"Ulefone"],[d,y]],[/droid.+; (a(?:015|06[35]|142p?))/i],[l,[p,"Nothing"],[d,y]],[/(blackberry|benq|palm(?=\-)|sonyericsson|acer|asus|dell|meizu|motorola|polytron|infinix|tecno)[-_ ]?([-\w]*)/i,/(hp) ([\w ]+\w)/i,/(asus)-?(\w+)/i,/(microsoft); (lumia[\w ]+)/i,/(lenovo)[-_ ]?([-\w]+)/i,/(jolla)/i,/(oppo) ?([\w ]+) bui/i],[p,l,[d,y]],[/(kobo)\s(ereader|touch)/i,/(archos) (gamepad2?)/i,/(hp).+(touchpad(?!.+tablet)|tablet)/i,/(kindle)\/([\w\.]+)/i,/(nook)[\w ]+build\/(\w+)/i,/(dell) (strea[kpr\d ]*[\dko])/i,/(le[- ]+pan)[- ]+(\w{1,9}) bui/i,/(trinity)[- ]*(t\d{3}) bui/i,/(gigaset)[- ]+(q\w{1,9}) bui/i,/(vodafone) ([\w ]+)(?:\)| bui)/i],[p,l,[d,q]],[/(surface duo)/i],[l,[p,je],[d,q]],[/droid [\d\.]+; (fp\du?)(?: b|\))/i],[l,[p,"Fairphone"],[d,y]],[/(u304aa)/i],[l,[p,"AT&T"],[d,y]],[/\bsie-(\w*)/i],[l,[p,"Siemens"],[d,y]],[/\b(rct\w+) b/i],[l,[p,"RCA"],[d,q]],[/\b(venue[\d ]{2,7}) b/i],[l,[p,"Dell"],[d,q]],[/\b(q(?:mv|ta)\w+) b/i],[l,[p,"Verizon"],[d,q]],[/\b(?:barnes[& ]+noble |bn[rt])([\w\+ ]*) b/i],[l,[p,"Barnes & Noble"],[d,q]],[/\b(tm\d{3}\w+) b/i],[l,[p,"NuVision"],[d,q]],[/\b(k88) b/i],[l,[p,"ZTE"],[d,q]],[/\b(nx\d{3}j) b/i],[l,[p,"ZTE"],[d,y]],[/\b(gen\d{3}) b.+49h/i],[l,[p,"Swiss"],[d,y]],[/\b(zur\d{3}) b/i],[l,[p,"Swiss"],[d,q]],[/\b((zeki)?tb.*\b) b/i],[l,[p,"Zeki"],[d,q]],[/\b([yr]\d{2}) b/i,/\b(dragon[- ]+touch |dt)(\w{5}) b/i],[[p,"Dragon Touch"],l,[d,q]],[/\b(ns-?\w{0,9}) b/i],[l,[p,"Insignia"],[d,q]],[/\b((nxa|next)-?\w{0,9}) b/i],[l,[p,"NextBook"],[d,q]],[/\b(xtreme\_)?(v(1[045]|2[015]|[3469]0|7[05])) b/i],[[p,"Voice"],l,[d,y]],[/\b(lvtel\-)?(v1[12]) b/i],[[p,"LvTel"],l,[d,y]],[/\b(ph-1) /i],[l,[p,"Essential"],[d,y]],[/\b(v(100md|700na|7011|917g).*\b) b/i],[l,[p,"Envizen"],[d,q]],[/\b(trio[-\w\. ]+) b/i],[l,[p,"MachSpeed"],[d,q]],[/\btu_(1491) b/i],[l,[p,"Rotor"],[d,q]],[/(shield[\w ]+) b/i],[l,[p,"Nvidia"],[d,q]],[/(sprint) (\w+)/i],[p,l,[d,y]],[/(kin\.[onetw]{3})/i],[[l,/\./g," "],[p,je],[d,y]],[/droid.+; (cc6666?|et5[16]|mc[239][23]x?|vc8[03]x?)\)/i],[l,[p,z],[d,q]],[/droid.+; (ec30|ps20|tc[2-8]\d[kx])\)/i],[l,[p,z],[d,y]],[/smart-tv.+(samsung)/i],[p,[d,I]],[/hbbtv.+maple;(\d+)/i],[[l,/^/,"SmartTV"],[p,Pe],[d,I]],[/(nux; netcast.+smarttv|lg (netcast\.tv-201\d|android tv))/i],[[p,Oe],[d,I]],[/(apple) ?tv/i],[p,[l,re+" TV"],[d,I]],[/crkey/i],[[l,Q+"cast"],[p,we],[d,I]],[/droid.+aft(\w+)( bui|\))/i],[l,[p,le],[d,I]],[/\(dtv[\);].+(aquos)/i,/(aquos-tv[\w ]+)\)/i],[l,[p,Fe],[d,I]],[/(bravia[\w ]+)( bui|\))/i],[l,[p,Ee],[d,I]],[/(mitv-\w{5}) bui/i],[l,[p,j],[d,I]],[/Hbbtv.*(technisat) (.*);/i],[p,l,[d,I]],[/\b(roku)[\dx]*[\)\/]((?:dvp-)?[\d\.]*)/i,/hbbtv\/\d+\.\d+\.\d+ +\([\w\+ ]*; *([\w\d][^;]*);([^;]*)/i],[[p,R],[l,R],[d,I]],[/\b(android tv|smart[- ]?tv|opera tv|tv; rv:)\b/i],[[d,I]],[/(ouya)/i,/(nintendo) ([wids3utch]+)/i],[p,l,[d,T]],[/droid.+; (shield) bui/i],[l,[p,"Nvidia"],[d,T]],[/(playstation [345portablevi]+)/i],[l,[p,Ee],[d,T]],[/\b(xbox(?: one)?(?!; xbox))[\); ]/i],[l,[p,je],[d,T]],[/\b(sm-[lr]\d\d[05][fnuw]?s?)\b/i],[l,[p,Pe],[d,se]],[/((pebble))app/i],[p,l,[d,se]],[/(watch)(?: ?os[,\/]|\d,\d\/)[\d\.]+/i],[l,[p,re],[d,se]],[/droid.+; (glass) \d/i],[l,[p,we],[d,se]],[/droid.+; (wt63?0{2,3})\)/i],[l,[p,z],[d,se]],[/(quest( \d| pro)?)/i],[l,[p,oe],[d,se]],[/(tesla)(?: qtcarbrowser|\/[-\w\.]+)/i],[p,[d,E]],[/(aeobc)\b/i],[l,[p,le],[d,E]],[/droid .+?; ([^;]+?)(?: bui|; wv\)|\) applew).+? mobile safari/i],[l,[d,y]],[/droid .+?; ([^;]+?)(?: bui|\) applew).+?(?! mobile) safari/i],[l,[d,q]],[/\b((tablet|tab)[;\/]|focus\/\d(?!.+mobile))/i],[[d,q]],[/(phone|mobile(?:[;\/]| [ \w\/\.]*safari)|pda(?=.+windows ce))/i],[[d,y]],[/(android[-\w\. ]{0,9});.+buil/i],[l,[p,"Generic"]]],engine:[[/windows.+ edge\/([\w\.]+)/i],[_,[v,ae+"HTML"]],[/webkit\/537\.36.+chrome\/(?!27)([\w\.]+)/i],[_,[v,"Blink"]],[/(presto)\/([\w\.]+)/i,/(webkit|trident|netfront|netsurf|amaya|lynx|w3m|goanna)\/([\w\.]+)/i,/ekioh(flow)\/([\w\.]+)/i,/(khtml|tasman|links)[\/ ]\(?([\w\.]+)/i,/(icab)[\/ ]([23]\.[\d\.]+)/i,/\b(libweb)/i],[v,_],[/rv\:([\w\.]{1,9})\b.+(gecko)/i],[_,v]],os:[[/microsoft (windows) (vista|xp)/i],[v,_],[/(windows (?:phone(?: os)?|mobile))[\/ ]?([\d\.\w ]*)/i],[v,[_,X,fe]],[/windows nt 6\.2; (arm)/i,/windows[\/ ]?([ntce\d\. ]+\w)(?!.+xbox)/i,/(?:win(?=3|9|n)|win 9x )([nt\d\.]+)/i],[[_,X,fe],[v,"Windows"]],[/ip[honead]{2,4}\b(?:.*os ([\w]+) like mac|; opera)/i,/(?:ios;fbsv\/|iphone.+ios[\/ ])([\d\.]+)/i,/cfnetwork\/.+darwin/i],[[_,/_/g,"."],[v,"iOS"]],[/(mac os x) ?([\w\. ]*)/i,/(macintosh|mac_powerpc\b)(?!.+haiku)/i],[[v,xe],[_,/_/g,"."]],[/droid ([\w\.]+)\b.+(android[- ]x86|harmonyos)/i],[_,v],[/(android|webos|qnx|bada|rim tablet os|maemo|meego|sailfish)[-\/ ]?([\w\.]*)/i,/(blackberry)\w*\/([\w\.]*)/i,/(tizen|kaios)[\/ ]([\w\.]+)/i,/\((series40);/i],[v,_],[/\(bb(10);/i],[_,[v,Se]],[/(?:symbian ?os|symbos|s60(?=;)|series60)[-\/ ]?([\w\.]*)/i],[_,[v,"Symbian"]],[/mozilla\/[\d\.]+ \((?:mobile|tablet|tv|mobile; [\w ]+); rv:.+ gecko\/([\w\.]+)/i],[_,[v,de+" OS"]],[/web0s;.+rt(tv)/i,/\b(?:hp)?wos(?:browser)?\/([\w\.]+)/i],[_,[v,"webOS"]],[/watch(?: ?os[,\/]|\d,\d\/)([\d\.]+)/i],[_,[v,"watchOS"]],[/crkey\/([\d\.]+)/i],[_,[v,Q+"cast"]],[/(cros) [\w]+(?:\)| ([\w\.]+)\b)/i],[[v,Ie],_],[/panasonic;(viera)/i,/(netrange)mmh/i,/(nettv)\/(\d+\.[\w\.]+)/i,/(nintendo|playstation) ([wids345portablevuch]+)/i,/(xbox); +xbox ([^\);]+)/i,/\b(joli|palm)\b ?(?:os)?\/?([\w\.]*)/i,/(mint)[\/\(\) ]?(\w*)/i,/(mageia|vectorlinux)[; ]/i,/([kxln]?ubuntu|debian|suse|opensuse|gentoo|arch(?= linux)|slackware|fedora|mandriva|centos|pclinuxos|red ?hat|zenwalk|linpus|raspbian|plan 9|minix|risc os|contiki|deepin|manjaro|elementary os|sabayon|linspire)(?: gnu\/linux)?(?: enterprise)?(?:[- ]linux)?(?:-gnu)?[-\/ ]?(?!chrom|package)([-\w\.]*)/i,/(hurd|linux) ?([\w\.]*)/i,/(gnu) ?([\w\.]*)/i,/\b([-frentopcghs]{0,5}bsd|dragonfly)[\/ ]?(?!amd|[ix346]{1,2}86)([\w\.]*)/i,/(haiku) (\w+)/i],[v,_],[/(sunos) ?([\w\.\d]*)/i],[[v,"Solaris"],_],[/((?:open)?solaris)[-\/ ]?([\w\.]*)/i,/(aix) ((\d)(?=\.|\)| )[\w\.])*/i,/\b(beos|os\/2|amigaos|morphos|openvms|fuchsia|hp-ux|serenityos)/i,/(unix) ?([\w\.]*)/i],[v,_]]},pe=function(ie,U){if(typeof ie===m&&(U=ie,ie=r),!(this instanceof pe))return new pe(ie,U).getResult();var B=typeof s!==k&&s.navigator?s.navigator:r,ve=ie||(B&&B.userAgent?B.userAgent:i),F=B&&B.userAgentData?B.userAgentData:r,Te=U?K(Re,U):Re,W=B&&B.userAgent==ve;return this.getBrowser=function(){var C={};return C[v]=r,C[_]=r,O.call(C,ve,Te.browser),C[w]=N(C[_]),W&&B&&B.brave&&typeof B.brave.isBrave==g&&(C[v]="Brave"),C},this.getCPU=function(){var C={};return C[A]=r,O.call(C,ve,Te.cpu),C},this.getDevice=function(){var C={};return C[p]=r,C[l]=r,C[d]=r,O.call(C,ve,Te.device),W&&!C[d]&&F&&F.mobile&&(C[d]=y),W&&C[l]=="Macintosh"&&B&&typeof B.standalone!==k&&B.maxTouchPoints&&B.maxTouchPoints>2&&(C[l]="iPad",C[d]=q),C},this.getEngine=function(){var C={};return C[v]=r,C[_]=r,O.call(C,ve,Te.engine),C},this.getOS=function(){var C={};return C[v]=r,C[_]=r,O.call(C,ve,Te.os),W&&!C[v]&&F&&F.platform&&F.platform!="Unknown"&&(C[v]=F.platform.replace(/chrome os/i,Ie).replace(/macos/i,xe)),C},this.getResult=function(){return{ua:this.getUA(),browser:this.getBrowser(),engine:this.getEngine(),os:this.getOS(),device:this.getDevice(),cpu:this.getCPU()}},this.getUA=function(){return ve},this.setUA=function(C){return ve=typeof C===b&&C.length>J?R(C,J):C,this},this.setUA(ve),this};pe.VERSION=u,pe.BROWSER=P([v,_,w]),pe.CPU=P([A]),pe.DEVICE=P([l,p,d,T,y,I,q,se,E]),pe.ENGINE=pe.OS=P([v,_]),e.exports&&(t=e.exports=pe),t.UAParser=pe;var ye=typeof s!==k&&(s.jQuery||s.Zepto);if(ye&&!ye.ua){var qe=new pe;ye.ua=qe.getResult(),ye.ua.get=function(){return qe.getUA()},ye.ua.set=function(ie){qe.setUA(ie);var U=qe.getResult();for(var B in U)ye.ua[B]=U[B]}}})(typeof window=="object"?window:An)})(Ja,Ja.exports)),Ja.exports}var $n=Pn();const Nn=In($n);var On=(e,t)=>{var s;return(s=t.onclose)==null?void 0:s.call(t)},Dn=e=>e.stopPropagation(),Un=(e,t)=>{var s;e.key==="Escape"&&((s=t.onclose)==null||s.call(t))},jn=S('<div class="actions svelte-srnf55"><!></div>'),Ln=S('<div class="backdrop svelte-srnf55" role="presentation"><div class="dialog svelte-srnf55" role="dialog" aria-modal="true" tabindex="-1"><h3 class="svelte-srnf55"> </h3> <div class="body svelte-srnf55"><!></div> <!></div></div>');function va(e,t){Pt(t,!0);var s=Na(),r=me(s);{var u=i=>{var h=Ln();h.__click=[On,t];var g=c(h);g.__click=[Dn],g.__keydown=[Un,t];var k=c(g),m=c(k),b=n(k,2),w=c(b);Ls(w,()=>t.children);var l=n(b,2);{var v=d=>{var p=jn(),_=c(p);Ls(_,()=>t.actions),f(d,p)};$(l,d=>{t.actions&&d(v)})}Z(()=>{Le(g,"aria-label",t.title),D(m,t.title)}),Qa(3,g,()=>Cn,()=>({duration:180,start:.96,opacity:0})),Qa(3,h,()=>to,()=>({duration:150})),f(i,h)};$(r,i=>{t.open&&i(u)})}f(e,s),$t()}aa(["click","keydown"]);var zn=S('<span class="spinner svelte-7abhsx" aria-label="Loading"></span>');function Xs(e,t){let s=ut(t,"size",3,28);var r=zn();Z(()=>Qr(r,`width: ${s()??""}px; height: ${s()??""}px;`)),f(e,r)}function wr(e){const t=e-1;return t*t*t+1}function Bn(e,t,s,r,u){o(t,!1),o(s,!a(s)),a(s)||o(r,!1),a(s)&&u()}function Mn(e,t,s,r){o(t,!1),o(s,!1),o(r,!a(r))}function Hn(e,t,s,r){o(t,!1),o(s,!1),o(r,!1)}var Jn=S('<div class="click-away svelte-9na4sa" role="presentation"></div>'),Vn=(e,t)=>o(t,!a(t)),Fn=S('<div class="launcher-header svelte-9na4sa"><span class="popup-section-label svelte-9na4sa">Your apps</span> <button><span class="material-symbols-rounded svelte-9na4sa" style="font-size: 18px;"> </span></button></div>'),Gn=(e,t)=>t(),Wn=S('<div class="sort-bar svelte-9na4sa"><label for="launcher-sort" class="svelte-9na4sa">Sort:</label> <select id="launcher-sort" class="svelte-9na4sa"><option class="svelte-9na4sa">Most recently used</option><option class="svelte-9na4sa">Most recently added</option><option class="svelte-9na4sa">Name (A–Z)</option><option class="svelte-9na4sa">Custom order</option></select></div>'),Yn=(e,t,s)=>t(a(s).id),Kn=(e,t,s)=>t(a(s).id,-1),Qn=(e,t,s)=>t(a(s).id,1),Xn=S('<div class="app-tile editing svelte-9na4sa" role="listitem" draggable="true"><button><span class="material-symbols-rounded svelte-9na4sa" style="font-size: 14px;">keep</span></button> <div><img></div> <span class="app-label svelte-9na4sa"> </span> <div class="reorder-btns svelte-9na4sa"><button aria-label="Move left" class="svelte-9na4sa"><span class="material-symbols-rounded svelte-9na4sa" style="font-size: 14px;">chevron_left</span></button> <button aria-label="Move right" class="svelte-9na4sa"><span class="material-symbols-rounded svelte-9na4sa" style="font-size: 14px;">chevron_right</span></button></div></div>'),Zn=S('<span class="pin-dot svelte-9na4sa" title="Pinned"></span>'),el=S('<a class="app-tile svelte-9na4sa" rel="noopener noreferrer"><!> <div><img></div> <span class="app-label svelte-9na4sa"> </span></a>'),tl=S('<div class="apps-grid svelte-9na4sa"></div>'),al=S('<div class="popup-divider svelte-9na4sa"></div>'),sl=S('<a class="app-tile svelte-9na4sa" rel="noopener noreferrer"><div><img></div> <span class="app-label svelte-9na4sa"> </span></a>'),rl=S('<!> <div class="popup-section-label svelte-9na4sa" style="padding: 4px 8px 10px;">Featured</div> <div class="apps-grid svelte-9na4sa"></div>',1),ol=S('<div class="app-tile svelte-9na4sa"><div class="icon-skeleton shimmer svelte-9na4sa"></div> <div class="label-skeleton shimmer svelte-9na4sa"></div></div>'),il=S('<div class="apps-grid svelte-9na4sa"></div>'),nl=S('<div class="empty-launcher svelte-9na4sa"><span class="material-symbols-rounded svelte-9na4sa" style="font-size: 32px; opacity: 0.45;">apps</span> <p class="svelte-9na4sa">No verified apps available yet.</p></div>'),ll=S('<div class="popup apps-popup svelte-9na4sa"><div class="sheet-handle svelte-9na4sa"></div> <div class="apps-scroll svelte-9na4sa"><!> <!> <!> <!> <!></div></div>'),cl=(e,t)=>o(t,!1),ul=(e,t,s)=>{o(t,!1),o(s,!0)},dl=S('<div class="popup profile-popup svelte-9na4sa"><div class="sheet-handle svelte-9na4sa"></div> <div class="profile-top svelte-9na4sa"><span class="profile-email svelte-9na4sa"> </span> <button class="close-x svelte-9na4sa" aria-label="Close"><span class="material-symbols-rounded svelte-9na4sa" style="font-size: 18px;">close</span></button></div> <div class="profile-center svelte-9na4sa"><img class="profile-big-avatar svelte-9na4sa"> <div class="profile-greeting svelte-9na4sa"> </div> <div class="profile-brand svelte-9na4sa"><img src="/static/dist/logo.svg" alt="" class="mini-logo svelte-9na4sa"> <span class="wordmark svelte-9na4sa">JoshAtticusID</span></div></div> <div class="profile-actions svelte-9na4sa"><!> <button class="subtle-signout svelte-9na4sa"><span class="material-symbols-rounded svelte-9na4sa" style="font-size: 18px;">logout</span> <span class="svelte-9na4sa">Sign out</span></button></div></div>'),vl=S("<!> <!>",1),pl=S('<p style="margin: 0;" class="svelte-9na4sa">You will be signed out of this device and your active session will be ended.</p>'),fl=S('<!> <div class="top-actions svelte-9na4sa"><div class="anchor svelte-9na4sa"><button aria-label="JoshAtticus Apps" title="Apps"><span class="material-symbols-rounded svelte-9na4sa">apps</span></button> <!></div> <div class="anchor svelte-9na4sa"><button aria-label="Account menu"><img class="svelte-9na4sa"></button> <!></div></div> <!>',1);function Za(e,t){Pt(t,!0);function s(N){return window.innerWidth<=640?{duration:280,easing:wr,css:O=>`transform: translateY(${(1-O)*100}%);`}:{duration:150,easing:wr,css:O=>`opacity: ${O}; transform: scale(${.96+.04*O});`}}let r=ut(t,"fullName",3,""),u=ut(t,"email",3,""),i=ut(t,"profilePicture",3,""),h=ut(t,"showManageAccount",3,!0),g=x(!1),k=x(!1),m=x(!1),b=x(!1),w=x(!1),l=x(at([])),v=x(at([])),d=x(!1),p=x(!1),_=x(at({}));const A="joshatticus_launcher_prefs_v1";let T=x(at({sort:"recent_used",pinned:[],order:[]})),y=x(null),q=x(""),I=x(""),se=x(""),E=ht(()=>r()||a(q)),J=ht(()=>u()||a(I)),le=ht(()=>i()||a(se)?`/static/uploads/${i()||a(se)}`:"/static/uploads/default.png");function re(){try{const N=localStorage.getItem(A);if(N){const R=JSON.parse(N);o(T,{sort:R.sort||"recent_used",pinned:Array.isArray(R.pinned)?R.pinned:[],order:Array.isArray(R.order)?R.order:[]},!0)}}catch{}}function G(){try{localStorage.setItem(A,JSON.stringify(a(T)))}catch{}}function Se(N){const R=new Set(a(T).pinned),O=new Map(a(T).order.map((ee,fe)=>[ee,fe])),X=(ee,fe)=>{const Re=R.has(ee.id)?0:1,pe=R.has(fe.id)?0:1;if(Re!==pe)return Re-pe;if(a(T).sort==="custom"){const ye=O.has(ee.id)?O.get(ee.id):9999,qe=O.has(fe.id)?O.get(fe.id):9999;return ye!==qe?ye-qe:(ee.name||"").localeCompare(fe.name||"")}if(a(T).sort==="recent_used"){const ye=ee.last_used?Date.parse(ee.last_used):0,qe=fe.last_used?Date.parse(fe.last_used):0;return qe!==ye?qe-ye:(ee.name||"").localeCompare(fe.name||"")}if(a(T).sort==="recent_added"){const ye=ee.created_at?Date.parse(ee.created_at):0,qe=fe.created_at?Date.parse(fe.created_at):0;return qe!==ye?qe-ye:(ee.name||"").localeCompare(fe.name||"")}return(ee.name||"").localeCompare(fe.name||"")};return[...N].sort(X)}let L=ht(()=>Se(a(l)));function Q(N){a(T).pinned.includes(N)?a(T).pinned=a(T).pinned.filter(R=>R!==N):a(T).pinned=[...a(T).pinned,N],G()}function ae(N,R){const O=a(L).map(fe=>fe.id),X=O.indexOf(N),ee=X+R;X<0||ee<0||ee>=O.length||([O[X],O[ee]]=[O[ee],O[X]],a(T).order=O,a(T).sort="custom",G())}function de(N){if(!a(y)||a(y)===N)return;const R=a(L).map(ee=>ee.id),O=R.indexOf(a(y)),X=R.indexOf(N);O<0||X<0||(R.splice(O,1),R.splice(X,0,a(y)),a(T).order=R,a(T).sort="custom",o(y,null),G())}function we(N){for(const R of N){if(!(R!=null&&R.icon)||a(_)[R.icon])continue;const O=new Image;O.onload=()=>{o(_,{...a(_),[R.icon]:!0},!0)},O.src=R.icon,O.complete&&o(_,{...a(_),[R.icon]:!0},!0)}}async function Ce(){if(!(a(d)||a(p))){o(p,!0);try{const N=await Je("/account/launcher-apps");if(N.ok){const R=await N.json();o(l,R.linked||[],!0),o(v,R.featured||[],!0),we([...a(l),...a(v)])}o(d,!0)}catch{}finally{o(p,!1)}}}async function Oe(){o(w,!0);try{await Je("/account/logout",{method:"POST"}).catch(()=>{}),Xa(),o(b,!1),be.navigate("/",{replace:!0})}finally{o(w,!1)}}ma(async()=>{if(re(),!r()&&!u()){const N=await Je("/account/details").catch(()=>null);if(N&&N.ok){const R=await N.json();o(q,R.full_name||"",!0),o(I,R.email||"",!0),o(se,R.profile_picture||"",!0)}}setTimeout(()=>{Ce()},150)});var je=fl(),ge=me(je);{var Ae=N=>{var R=Jn();R.__click=[Hn,g,k,m],f(N,R)};$(ge,N=>{(a(g)||a(m))&&N(Ae)})}var Pe=n(ge,2),Fe=c(Pe),Ee=c(Fe);let j;Ee.__click=[Bn,m,g,k,Ce];var z=n(Ee,2);{var oe=N=>{var R=ll(),O=n(c(R),2),X=c(O);{var ee=F=>{var Te=Fn(),W=n(c(Te),2);let C;W.__click=[Vn,k];var H=c(W),ce=c(H);Z(Y=>{C=Ve(W,1,"mini-icon-btn svelte-9na4sa",null,C,Y),Le(W,"title",a(k)?"Done":"Customize & sort"),D(ce,a(k)?"check":"edit")},[()=>({active:a(k)})]),f(F,Te)};$(X,F=>{a(L).length>0&&F(ee)})}var fe=n(X,2);{var Re=F=>{var Te=Wn(),W=n(c(Te),2);W.__change=[Gn,G];var C=c(W);C.value=(C.__value="recent_used")==null?"":"recent_used";var H=n(C);H.value=(H.__value="recent_added")==null?"":"recent_added";var ce=n(H);ce.value=(ce.__value="name")==null?"":"name";var Y=n(ce);Y.value=(Y.__value="custom")==null?"":"custom",Ai(W,()=>a(T).sort,$e=>a(T).sort=$e),f(F,Te)};$(fe,F=>{a(k)&&a(l).length>0&&F(Re)})}var pe=n(fe,2);{var ye=F=>{var Te=tl();wt(Te,21,()=>a(L),gt,(W,C,H)=>{var ce=Na(),Y=me(ce);{var $e=De=>{var Be=Xn(),Ge=c(Be);let it;Ge.__click=[Yn,Q,C];var dt=n(Ge,2);let qt;var rt=c(dt);let Bt;var Nt=n(dt,2),Vt=c(Nt),Tt=n(Nt,2),Ot=c(Tt);Ot.disabled=H===0,Ot.__click=[Kn,ae,C];var ba=n(Ot,2);ba.__click=[Qn,ae,C],Z((ga,Ia,he,ue)=>{it=Ve(Ge,1,"pin-btn svelte-9na4sa",null,it,ga),Le(Ge,"title",Ia),qt=Ve(dt,1,"app-icon-box svelte-9na4sa",null,qt,he),Le(rt,"src",a(C).icon),Le(rt,"alt",a(C).name),Bt=Ve(rt,1,"app-icon svelte-9na4sa",null,Bt,ue),Le(Nt,"title",a(C).name),D(Vt,a(C).short_name||a(C).name),ba.disabled=H===a(L).length-1},[()=>({pinned:a(T).pinned.includes(a(C).id)}),()=>a(T).pinned.includes(a(C).id)?"Unpin":"Pin to top",()=>({shimmer:!a(_)[a(C).icon]}),()=>({loaded:a(_)[a(C).icon]})]),xt("dragstart",Be,()=>o(y,a(C).id,!0)),xt("dragover",Be,ga=>ga.preventDefault()),xt("drop",Be,()=>de(a(C).id)),xt("load",rt,()=>o(_,{...a(_),[a(C).icon]:!0},!0)),f(De,Be)},_e=De=>{var Be=el(),Ge=c(Be);{var it=Tt=>{var Ot=Zn();f(Tt,Ot)};$(Ge,Tt=>{a(T).pinned.includes(a(C).id)&&Tt(it)})}var dt=n(Ge,2);let qt;var rt=c(dt);let Bt;var Nt=n(dt,2),Vt=c(Nt);Z((Tt,Ot)=>{Le(Be,"href",a(C).url),qt=Ve(dt,1,"app-icon-box svelte-9na4sa",null,qt,Tt),Le(rt,"src",a(C).icon),Le(rt,"alt",a(C).name),Bt=Ve(rt,1,"app-icon svelte-9na4sa",null,Bt,Ot),Le(Nt,"title",a(C).name),D(Vt,a(C).short_name||a(C).name)},[()=>({shimmer:!a(_)[a(C).icon]}),()=>({loaded:a(_)[a(C).icon]})]),xt("load",rt,()=>o(_,{...a(_),[a(C).icon]:!0},!0)),f(De,Be)};$(Y,De=>{a(k)?De($e):De(_e,!1)})}f(W,ce)}),f(F,Te)};$(pe,F=>{a(L).length>0&&F(ye)})}var qe=n(pe,2);{var ie=F=>{var Te=rl(),W=me(Te);{var C=ce=>{var Y=al();f(ce,Y)};$(W,ce=>{a(L).length>0&&ce(C)})}var H=n(W,4);wt(H,21,()=>a(v),gt,(ce,Y)=>{var $e=sl(),_e=c($e);let De;var Be=c(_e);let Ge;var it=n(_e,2),dt=c(it);Z((qt,rt)=>{Le($e,"href",a(Y).url),De=Ve(_e,1,"app-icon-box svelte-9na4sa",null,De,qt),Le(Be,"src",a(Y).icon),Le(Be,"alt",a(Y).name),Ge=Ve(Be,1,"app-icon svelte-9na4sa",null,Ge,rt),Le(it,"title",a(Y).name),D(dt,a(Y).short_name||a(Y).name)},[()=>({shimmer:!a(_)[a(Y).icon]}),()=>({loaded:a(_)[a(Y).icon]})]),xt("load",Be,()=>o(_,{...a(_),[a(Y).icon]:!0},!0)),f(ce,$e)}),f(F,Te)};$(qe,F=>{a(v).length>0&&F(ie)})}var U=n(qe,2);{var B=F=>{var Te=il();wt(Te,20,()=>[0,1,2],gt,(W,C)=>{var H=ol();f(W,H)}),f(F,Te)},ve=(F,Te)=>{{var W=C=>{var H=nl();f(C,H)};$(F,C=>{a(L).length===0&&a(v).length===0&&C(W)},Te)}};$(U,F=>{a(p)&&!a(d)?F(B):F(ve,!1)})}Qa(3,R,()=>s),f(N,R)};$(z,N=>{a(g)&&N(oe)})}var Ie=n(Fe,2),xe=c(Ie);let Ne;xe.__click=[Mn,g,k,m];var K=c(xe),P=n(xe,2);{var V=N=>{var R=dl(),O=n(c(R),2),X=c(O),ee=c(X),fe=n(X,2);fe.__click=[cl,m];var Re=n(O,2),pe=c(Re),ye=n(pe,2),qe=c(ye),ie=n(Re,2),U=c(ie);{var B=F=>{te(F,{variant:"outlined",fullWidth:!0,onclick:()=>{o(m,!1),be.navigate("/dashboard")},children:(Te,W)=>{var C=ne("Manage your JoshAtticusID");f(Te,C)},$$slots:{default:!0}})};$(U,F=>{h()&&F(B)})}var ve=n(U,2);ve.__click=[ul,m,b],Z(()=>{D(ee,a(J)),Le(pe,"src",a(le)),Le(pe,"alt",a(E)),D(qe,`Hi, ${a(E)||"there"}!`)}),Qa(3,R,()=>s),f(N,R)};$(P,N=>{a(m)&&N(V)})}var M=n(Pe,2);va(M,{get open(){return a(b)},title:"Sign out of JoshAtticusID?",onclose:()=>o(b,!1),actions:R=>{var O=vl(),X=me(O);te(X,{variant:"tonal",onclick:()=>o(b,!1),children:(fe,Re)=>{var pe=ne("Cancel");f(fe,pe)},$$slots:{default:!0}});var ee=n(X,2);te(ee,{variant:"filled",get loading(){return a(w)},onclick:Oe,children:(fe,Re)=>{var pe=ne("Sign out");f(fe,pe)},$$slots:{default:!0}}),f(R,O)},children:(R,O)=>{var X=pl();f(R,X)},$$slots:{actions:!0,default:!0}}),Z((N,R)=>{j=Ve(Ee,1,"icon-circle svelte-9na4sa",null,j,N),Ne=Ve(xe,1,"avatar-btn svelte-9na4sa",null,Ne,R),Le(xe,"title",a(J)||"Account"),Le(K,"src",a(le)),Le(K,"alt",a(E)||"Profile")},[()=>({active:a(g)}),()=>({active:a(m)})]),f(e,je),$t()}aa(["click","change"]);var _l=(e,t)=>o(t,!a(t)),hl=(e,t)=>o(t,!1),ml=(e,t,s)=>{o(t,"overview"),o(s,!1)},bl=(e,t,s)=>{o(t,"personal"),o(s,!1)},gl=(e,t,s)=>{o(t,"security"),o(s,!1)},wl=(e,t,s)=>{o(t,"apps"),o(s,!1)},yl=()=>be.navigate("/developer"),kl=()=>be.navigate("/admin"),Sl=S('<button class="nav-item svelte-xm0hg5"><span class="material-symbols-rounded">admin_panel_settings</span> <span>Admin Panel</span></button>'),xl=e=>{e.preventDefault(),be.navigate("/legal")},ql=e=>{e.preventDefault(),be.navigate("/privacy")},Tl=e=>{e.preventDefault(),be.navigate("/terms")},El=S('<div class="center-loading svelte-xm0hg5"><!></div>'),Rl=(e,t)=>{var s;return(s=a(t))==null?void 0:s.click()},Cl=S('<div class="hero-card svelte-xm0hg5"><div class="avatar-wrap svelte-xm0hg5"><img class="hero-avatar svelte-xm0hg5"> <input type="file" accept="image/*" hidden> <button class="avatar-edit-btn svelte-xm0hg5" title="Change profile picture"><span class="material-symbols-rounded" style="font-size: 18px;">photo_camera</span></button></div> <div><h1 class="svelte-xm0hg5"> </h1> <p class="muted svelte-xm0hg5"> </p></div></div> <div class="grid-cards svelte-xm0hg5"><div class="card svelte-xm0hg5"><div class="card-head svelte-xm0hg5"><span class="material-symbols-rounded card-icon svelte-xm0hg5">shield</span> <h3 class="svelte-xm0hg5">Security Score</h3></div> <div class="score-value svelte-xm0hg5"> <span class="score-max svelte-xm0hg5">/10</span></div> <p class="muted svelte-xm0hg5"> </p> <!></div> <div class="card svelte-xm0hg5"><div class="card-head svelte-xm0hg5"><span class="material-symbols-rounded card-icon svelte-xm0hg5">apps</span> <h3 class="svelte-xm0hg5">Connected Apps</h3></div> <div class="score-value svelte-xm0hg5"> </div> <p class="muted svelte-xm0hg5">Third-party apps with access to your ID</p> <!></div></div>',1),Il=S('<span class="material-symbols-rounded" style="font-size: 18px;">edit</span> Edit',1),Al=S('<form class="stack-form svelte-xm0hg5"><!> <!> <!> <div class="form-actions svelte-xm0hg5"><!> <!></div></form>'),Pl=S('<div class="info-list svelte-xm0hg5"><div class="info-row svelte-xm0hg5"><span class="info-label svelte-xm0hg5">Full Name</span> <span class="info-value svelte-xm0hg5"> </span></div> <div class="info-row svelte-xm0hg5"><span class="info-label svelte-xm0hg5">Date of Birth</span> <span class="info-value svelte-xm0hg5"> </span></div> <div class="info-row svelte-xm0hg5"><span class="info-label svelte-xm0hg5">Email</span> <span class="info-value svelte-xm0hg5"> </span></div></div>'),$l=S('<h1 class="page-title svelte-xm0hg5">Personal Info</h1> <div class="card form-card svelte-xm0hg5" style="margin-bottom: 20px;"><div class="avatar-row svelte-xm0hg5"><div class="avatar-row-left svelte-xm0hg5"><img class="personal-avatar svelte-xm0hg5"> <div><h3 style="margin: 0 0 4px;" class="svelte-xm0hg5">Profile Picture</h3> <p class="muted svelte-xm0hg5" style="margin: 0;">A profile picture helps personalize your account.</p></div></div> <input type="file" accept="image/*" hidden> <!></div></div> <div class="card form-card svelte-xm0hg5"><div class="section-head svelte-xm0hg5"><h3 class="svelte-xm0hg5">Profile Details</h3> <!></div> <!></div>',1),Nl=S('<span class="material-symbols-rounded" style="font-size: 18px;">key</span> Change password',1),Ol=S("<strong> </strong><!>",1),Dl=S("<li><!></li>"),Ul=S('<h4 style="margin-top: 24px;">Recommendations</h4> <ul class="reason-list svelte-xm0hg5"></ul>',1),jl=S('<span class="pill-tag svelte-xm0hg5">Current</span>'),Ll=S('<div class="list-row svelte-xm0hg5"><div><strong> </strong> <!> <div class="muted small svelte-xm0hg5"> </div></div> <!></div>'),zl=S('<div class="list-row svelte-xm0hg5"><div><strong> </strong> <div class="muted small svelte-xm0hg5"> </div></div> <span class="pill-tag svelte-xm0hg5"> </span></div>'),Bl=S(`<h1 class="page-title svelte-xm0hg5">Security</h1> <div class="grid-cards svelte-xm0hg5"><div class="card svelte-xm0hg5"><h3 class="svelte-xm0hg5">Password</h3> <p class="muted svelte-xm0hg5">Choose a strong password and don't reuse it for other accounts. Changing your password will sign out other sessions.</p> <!></div> <div class="card svelte-xm0hg5"><h3 class="svelte-xm0hg5">Legacy Device Sign-in</h3> <p class="muted svelte-xm0hg5">Allow signing in on older browsers that don't support modern JavaScript.</p> <div class="toggle-row svelte-xm0hg5"><span> </span> <!></div> <!></div></div> <div class="card svelte-xm0hg5" style="margin-top: 20px;"><h3 class="svelte-xm0hg5">Active Sessions</h3> <div class="item-list svelte-xm0hg5"></div></div> <div class="card svelte-xm0hg5" style="margin-top: 20px;"><h3 class="svelte-xm0hg5">Recent Login Activity</h3> <div class="item-list svelte-xm0hg5"></div></div>`,1),Ml=S(`<div class="card empty-card svelte-xm0hg5"><span class="material-symbols-rounded" style="font-size: 40px; opacity: 0.5;">apps</span> <p class="muted svelte-xm0hg5">You haven't authorized any applications yet.</p></div>`),Hl=S('<span class="pill-tag svelte-xm0hg5"> </span>'),Jl=S('<div class="card app-row svelte-xm0hg5"><div><div class="app-name svelte-xm0hg5"><strong> </strong> <!></div> <div class="muted small svelte-xm0hg5"> </div> <div class="scope-chips svelte-xm0hg5"></div></div> <!></div>'),Vl=S('<div class="item-list svelte-xm0hg5"></div>'),Fl=S('<h1 class="page-title svelte-xm0hg5">Connected Apps</h1> <!>',1),Gl=S("<div><!></div>"),Wl=e=>{e.preventDefault(),be.navigate("/terms")},Yl=e=>{e.preventDefault(),be.navigate("/privacy")},Kl=S('<p> </p> <p>Review our <a href="/terms">Terms of Service</a> and <a href="/privacy">Privacy Policy</a>.</p>',1),Ql=S('<p style="margin-top: 0;">To continue, please sign in again with your current password for <strong> </strong>.</p> <form class="stack-form svelte-xm0hg5"><!> <div class="form-actions svelte-xm0hg5"><!> <!></div></form>',1),Xl=S('<p style="margin-top: 0;">Choose a strong new password for your JoshAtticusID.</p> <form class="stack-form svelte-xm0hg5"><!> <!> <div class="form-actions svelte-xm0hg5"><!> <!></div></form>',1),Zl=S("<p> </p>"),ec=S('<div class="layout svelte-xm0hg5"><header class="mobile-bar svelte-xm0hg5"><button class="icon-btn svelte-xm0hg5" aria-label="Menu"><span class="material-symbols-rounded">menu</span></button> <span class="wordmark mobile-title">JoshAtticusID</span> <!></header> <div role="presentation"></div> <aside><div class="sidebar-header svelte-xm0hg5"><img src="/static/dist/logo.svg" alt="JoshAtticusID" class="logo-img svelte-xm0hg5"> <span class="wordmark">JoshAtticusID</span></div> <nav class="nav-list svelte-xm0hg5"><button><span>home</span> <span>Overview</span></button> <button><span>person</span> <span>Personal Info</span></button> <button><span>security</span> <span>Security</span></button> <button><span>apps</span> <span>Connected Apps</span></button> <div class="nav-divider svelte-xm0hg5"></div> <button class="nav-item svelte-xm0hg5"><span class="material-symbols-rounded">code</span> <span>Developer Portal</span></button> <!></nav> <div class="sidebar-footer svelte-xm0hg5"><div class="legal-links svelte-xm0hg5"><a href="/legal">Legal</a> <span>·</span> <a href="/privacy">Privacy</a> <span>·</span> <a href="/terms">Terms</a></div></div></aside> <main class="content svelte-xm0hg5"><div class="desktop-top-actions svelte-xm0hg5"><!></div> <!></main></div> <!> <!> <!>',1);function tc(e,t){Pt(t,!0);let s=x("overview"),r=x(!1),u=x(!0),i=x(at({full_name:"",email:"",dob:"",profile_picture:"",email_verified:!1})),h=x(!1),g=x(at([])),k=x(at([])),m=x(0),b=x(at([])),w=x(!0),l=x(at([])),v=x(!1),d=x(""),p=x(""),_=x(!1),A=x(!1),T=x(void 0),y=x(!1),q=x("reauth"),I=x(""),se=x(""),E=x(""),J=x(""),le=x(!1),re=x(!1),G=x(""),Se=x(!1),L=x(""),Q=x("");function ae(he,ue){o(L,he,!0),o(Q,ue,!0),o(Se,!0)}function de(he){if(!he)return"Unknown Device";const ue=new Nn(he).getResult(),Ue=ue.browser.name||"Browser",Ke=ue.os.name||"Unknown OS";return`${Ue} on ${Ke}`}async function we(){if(!fa()){be.navigate("/?reason=invalid_token",{replace:!0});return}try{const[ue,Ue,Ke]=await Promise.all([Je("/account/details"),Je("/account/is-admin"),Je("/account/legal-status")]);if(!ue.ok){Xa(),be.navigate("/?reason=expired_token",{replace:!0});return}const ke=await ue.json();if(o(i,ke,!0),o(d,ke.full_name||"",!0),o(p,ke.dob||"",!0),Ue.ok){const We=await Ue.json();o(h,!!We.is_admin,!0)}if(Ke.ok){const We=await Ke.json();(!We.has_accepted_legal||!We.has_acknowledged_legal_update)&&(o(G,We.has_accepted_legal?"We have updated our Terms of Service or Privacy Policy. Please review and acknowledge the updates.":"Please review and accept our Terms of Service and Privacy Policy to continue using JoshAtticusID.",!0),o(re,!0))}await Promise.all([Ce(),Oe()])}finally{o(u,!1)}}async function Ce(){const he=await Je("/account/security");if(he.ok){const ue=await he.json();o(g,ue.sessions||[],!0),o(k,ue.loginHistory||[],!0),o(m,ue.securityScore||0,!0),o(b,ue.scoreReasons||[],!0),o(w,ue.allowLegacySignin??!0,!0)}}async function Oe(){const he=await Je("/account/authorized-apps");if(he.ok){const ue=await he.json();o(l,ue.apps||[],!0)}}async function je(he){var Ke;const ue=he.target,Ue=(Ke=ue.files)==null?void 0:Ke[0];if(Ue){o(A,!0);try{const ke=new FormData;ke.append("file",Ue);const We=await Je("/account/profile-picture",{method:"POST",body:ke}),Qe=await We.json().catch(()=>({}));We.ok?(a(i).profile_picture=Qe.filename||a(i).profile_picture,ae("Updated","Profile picture updated successfully.")):ae("Upload failed",Qe.message||"Could not upload profile picture.")}finally{o(A,!1),ue.value=""}}}async function ge(he){he.preventDefault(),o(_,!0);try{const ue=await Je("/account/update-profile",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({full_name:a(d).trim(),dob:a(p)})}),Ue=await ue.json().catch(()=>({}));ue.ok?(a(i).full_name=a(d).trim(),a(i).dob=a(p),o(v,!1),ae("Saved","Your profile details have been updated.")):ae("Error",Ue.message||"Could not update profile.")}finally{o(_,!1)}}function Ae(){o(q,"reauth"),o(I,""),o(se,""),o(E,""),o(J,""),o(y,!0)}async function Pe(he){if(he.preventDefault(),o(J,""),!a(I)){o(J,"Please enter your current password.");return}o(le,!0);try{const ue=await fetch("/account/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({email:a(i).email,password:a(I)})});if(ue.ok)o(q,"change");else{const Ue=await ue.json().catch(()=>({}));o(J,Ue.message||"Incorrect password. Please try again.",!0)}}catch{o(J,"Network error. Please try again.")}finally{o(le,!1)}}async function Fe(he){if(he.preventDefault(),o(J,""),a(se)!==a(E)){o(J,"New passwords do not match.");return}o(le,!0);try{const ue=await Je("/account/change-password",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({old_password:a(I),new_password:a(se)})}),Ue=await ue.json().catch(()=>({}));ue.ok?(o(y,!1),o(I,""),o(se,""),o(E,""),ae("Password updated","Your password has been changed and other sessions were signed out."),await Ce()):o(J,Ue.message||"Could not change password.",!0)}finally{o(le,!1)}}async function Ee(he){(await Je("/account/end-session",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({sessionId:he})})).ok&&await Ce()}async function j(){const he=!a(w);(await Je("/account/security/toggle-legacy-signin",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({allow_legacy_signin:he})})).ok&&o(w,he)}async function z(he){(await Je("/account/revoke-app",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({app_id:he})})).ok&&o(l,a(l).filter(Ue=>Ue.id!==he),!0)}async function oe(){(await Je("/account/accept-legal",{method:"POST"})).ok&&o(re,!1)}ma(()=>{document.title="Dashboard - JoshAtticusID",we()});function Ie(){return a(i).profile_picture?`/static/uploads/${a(i).profile_picture}`:"/static/uploads/default.png"}var xe=ec(),Ne=me(xe),K=c(Ne),P=c(K);P.__click=[_l,r];var V=n(P,4);Za(V,{get fullName(){return a(i).full_name},get email(){return a(i).email},get profilePicture(){return a(i).profile_picture},showManageAccount:!1});var M=n(K,2);let N;M.__click=[hl,r];var R=n(M,2);let O;var X=n(c(R),2),ee=c(X);let fe;ee.__click=[ml,s,r];var Re=c(ee);let pe;var ye=n(ee,2);let qe;ye.__click=[bl,s,r];var ie=c(ye);let U;var B=n(ye,2);let ve;B.__click=[gl,s,r];var F=c(B);let Te;var W=n(B,2);let C;W.__click=[wl,s,r];var H=c(W);let ce;var Y=n(W,4);Y.__click=[yl];var $e=n(Y,2);{var _e=he=>{var ue=Sl();ue.__click=[kl],f(he,ue)};$($e,he=>{a(h)&&he(_e)})}var De=n(X,2),Be=c(De),Ge=c(Be);Ge.__click=[xl];var it=n(Ge,4);it.__click=[ql];var dt=n(it,4);dt.__click=[Tl];var qt=n(R,2),rt=c(qt),Bt=c(rt);Za(Bt,{get fullName(){return a(i).full_name},get email(){return a(i).email},get profilePicture(){return a(i).profile_picture},showManageAccount:!1});var Nt=n(rt,2);{var Vt=he=>{var ue=El(),Ue=c(ue);Xs(Ue,{size:36}),f(he,ue)},Tt=he=>{var ue=Na(),Ue=me(ue);_i(Ue,()=>a(s),Ke=>{var ke=Gl(),We=c(ke);{var Qe=vt=>{var Mt=Cl(),sa=me(Mt),ra=c(sa),pt=c(ra),Dt=n(pt,2);Dt.__change=je,_r(Dt,ct=>o(T,ct),()=>a(T));var nt=n(Dt,2);nt.__click=[Rl,T];var oa=n(ra,2),Xe=c(oa),Ht=c(Xe),St=n(Xe,2),Ft=c(St),wa=n(sa,2),ia=c(wa),na=n(c(ia),2),ya=c(na),Et=n(na,2),Gt=c(Et),qa=n(Et,2);te(qa,{variant:"tonal",onclick:()=>o(s,"security"),children:(ct,Wt)=>{var Ze=ne("Review security");f(ct,Ze)},$$slots:{default:!0}});var Me=n(ia,2),lt=n(c(Me),2),ft=c(lt),Rt=n(lt,4);te(Rt,{variant:"tonal",onclick:()=>o(s,"apps"),children:(ct,Wt)=>{var Ze=ne("Manage apps");f(ct,Ze)},$$slots:{default:!0}}),Z(ct=>{Le(pt,"src",ct),Le(pt,"alt",a(i).full_name),nt.disabled=a(A),D(Ht,`Welcome, ${a(i).full_name??""}`),D(Ft,a(i).email),D(ya,a(m)),D(Gt,`${a(g).length??""} active ${(a(g).length===1?"session":"sessions")??""}`),D(ft,a(l).length)},[Ie]),f(vt,Mt)},kt=(vt,Mt)=>{{var sa=pt=>{var Dt=$l(),nt=n(me(Dt),2),oa=c(nt),Xe=c(oa),Ht=c(Xe),St=n(Xe,2);St.__change=je,_r(St,Me=>o(T,Me),()=>a(T));var Ft=n(St,2);te(Ft,{variant:"tonal",get loading(){return a(A)},onclick:()=>{var Me;return(Me=a(T))==null?void 0:Me.click()},children:(Me,lt)=>{var ft=ne("Change photo");f(Me,ft)},$$slots:{default:!0}});var wa=n(nt,2),ia=c(wa),na=n(c(ia),2);{var ya=Me=>{te(Me,{variant:"tonal",onclick:()=>{o(d,a(i).full_name||"",!0),o(p,a(i).dob||"",!0),o(v,!0)},children:(lt,ft)=>{var Rt=Il();f(lt,Rt)},$$slots:{default:!0}})};$(na,Me=>{a(v)||Me(ya)})}var Et=n(ia,2);{var Gt=Me=>{var lt=Al(),ft=c(lt);et(ft,{id:"fullName",label:"Full Name",required:!0,get value(){return a(d)},set value(Ye){o(d,Ye,!0)}});var Rt=n(ft,2);et(Rt,{id:"dob",label:"Date of Birth",type:"date",required:!0,get value(){return a(p)},set value(Ye){o(p,Ye,!0)}});var ct=n(Rt,2);et(ct,{id:"emailReadonly",label:"Email",get value(){return a(i).email},disabled:!0});var Wt=n(ct,2),Ze=c(Wt);te(Ze,{variant:"tonal",onclick:()=>o(v,!1),children:(Ye,Ct)=>{var ot=ne("Cancel");f(Ye,ot)},$$slots:{default:!0}});var st=n(Ze,2);te(st,{type:"submit",get loading(){return a(_)},children:(Ye,Ct)=>{var ot=ne("Save");f(Ye,ot)},$$slots:{default:!0}}),xt("submit",lt,ge),f(Me,lt)},qa=Me=>{var lt=Pl(),ft=c(lt),Rt=n(c(ft),2),ct=c(Rt),Wt=n(ft,2),Ze=n(c(Wt),2),st=c(Ze),Ye=n(Wt,2),Ct=n(c(Ye),2),ot=c(Ct);Z(Yt=>{D(ct,a(i).full_name),D(st,Yt),D(ot,a(i).email)},[()=>Fa(a(i).dob)]),f(Me,lt)};$(Et,Me=>{a(v)?Me(Gt):Me(qa,!1)})}Z(Me=>{Le(Ht,"src",Me),Le(Ht,"alt",a(i).full_name)},[Ie]),f(pt,Dt)},ra=(pt,Dt)=>{{var nt=Xe=>{var Ht=Bl(),St=n(me(Ht),2),Ft=c(St),wa=n(c(Ft),4);te(wa,{variant:"tonal",onclick:Ae,children:(Ze,st)=>{var Ye=Nl();f(Ze,Ye)},$$slots:{default:!0}});var ia=n(Ft,2),na=n(c(ia),4),ya=c(na),Et=c(ya),Gt=n(ya,2);const qa=ht(()=>a(w)?"tonal":"filled");te(Gt,{get variant(){return a(qa)},onclick:j,children:(Ze,st)=>{var Ye=ne();Z(()=>D(Ye,a(w)?"Disable":"Enable")),f(Ze,Ye)},$$slots:{default:!0}});var Me=n(na,2);{var lt=Ze=>{var st=Ul(),Ye=n(me(st),2);wt(Ye,21,()=>a(b),gt,(Ct,ot)=>{var Yt=Dl(),_t=c(Yt);{var Kt=Ut=>{var la=ne();Z(()=>D(la,a(ot))),f(Ut,la)},Qt=Ut=>{var la=Ol(),Aa=me(la),Jt=c(Aa),Ta=n(Aa);{var Zs=Ba=>{var er=ne();Z(()=>D(er,`— ${a(ot).recommendation??""}`)),f(Ba,er)};$(Ta,Ba=>{a(ot).recommendation&&Ba(Zs)})}Z(()=>D(Jt,a(ot).reason)),f(Ut,la)};$(_t,Ut=>{typeof a(ot)=="string"?Ut(Kt):Ut(Qt,!1)})}f(Ct,Yt)}),f(Ze,st)};$(Me,Ze=>{a(b).length>0&&Ze(lt)})}var ft=n(St,2),Rt=n(c(ft),2);wt(Rt,21,()=>a(g),gt,(Ze,st)=>{var Ye=Ll(),Ct=c(Ye),ot=c(Ct),Yt=c(ot),_t=n(ot,2);{var Kt=Jt=>{var Ta=jl();f(Jt,Ta)};$(_t,Jt=>{a(st).current&&Jt(Kt)})}var Qt=n(_t,2),Ut=c(Qt),la=n(Ct,2);{var Aa=Jt=>{te(Jt,{variant:"danger",onclick:()=>Ee(a(st).id),children:(Ta,Zs)=>{var Ba=ne("Sign out");f(Ta,Ba)},$$slots:{default:!0}})};$(la,Jt=>{a(st).current||Jt(Aa)})}Z((Jt,Ta)=>{D(Yt,Jt),D(Ut,`Last active: ${Ta??""}`)},[()=>de(a(st).deviceName),()=>mr(a(st).lastActive)]),f(Ze,Ye)});var ct=n(ft,2),Wt=n(c(ct),2);wt(Wt,21,()=>a(k),gt,(Ze,st)=>{var Ye=zl(),Ct=c(Ye),ot=c(Ct),Yt=c(ot),_t=n(ot,2),Kt=c(_t),Qt=n(Ct,2),Ut=c(Qt);Z((la,Aa)=>{D(Yt,la),D(Kt,Aa),D(Ut,a(st).action||"login")},[()=>de(a(st).deviceName),()=>mr(a(st).timestamp)]),f(Ze,Ye)}),Z(()=>D(Et,a(w)?"Enabled":"Disabled")),f(Xe,Ht)},oa=(Xe,Ht)=>{{var St=Ft=>{var wa=Fl(),ia=n(me(wa),2);{var na=Et=>{var Gt=Ml();f(Et,Gt)},ya=Et=>{var Gt=Vl();wt(Gt,21,()=>a(l),gt,(qa,Me)=>{var lt=Jl(),ft=c(lt),Rt=c(ft),ct=c(Rt),Wt=c(ct),Ze=n(ct,2);{var st=_t=>{is(_t)};$(Ze,_t=>{a(Me).verified&&_t(st)})}var Ye=n(Rt,2),Ct=c(Ye),ot=n(Ye,2);wt(ot,21,()=>a(Me).scopes,gt,(_t,Kt)=>{var Qt=Hl(),Ut=c(Qt);Z(()=>D(Ut,a(Kt))),f(_t,Qt)});var Yt=n(ft,2);te(Yt,{variant:"danger",onclick:()=>z(a(Me).id),children:(_t,Kt)=>{var Qt=ne("Revoke");f(_t,Qt)},$$slots:{default:!0}}),Z((_t,Kt)=>{D(Wt,a(Me).name),D(Ct,`Authorized ${_t??""} · Last used ${Kt??""}`)},[()=>Fa(a(Me).created_at),()=>Fa(a(Me).last_used)]),f(qa,lt)}),f(Et,Gt)};$(ia,Et=>{a(l).length===0?Et(na):Et(ya,!1)})}f(Ft,wa)};$(Xe,Ft=>{a(s)==="apps"&&Ft(St)},Ht)}};$(pt,Xe=>{a(s)==="security"?Xe(nt):Xe(oa,!1)},Dt)}};$(vt,pt=>{a(s)==="personal"?pt(sa):pt(ra,!1)},Mt)}};$(We,vt=>{a(s)==="overview"?vt(Qe):vt(kt,!1)})}Qa(1,ke,()=>to,()=>({duration:150})),f(Ke,ke)}),f(he,ue)};$(Nt,he=>{a(u)?he(Vt):he(Tt,!1)})}var Ot=n(Ne,2);va(Ot,{get open(){return a(re)},title:"Legal Terms",actions:ue=>{te(ue,{onclick:oe,children:(Ue,Ke)=>{var ke=ne("I Agree");f(Ue,ke)},$$slots:{default:!0}})},children:(ue,Ue)=>{var Ke=Kl(),ke=me(Ke),We=c(ke),Qe=n(ke,2),kt=n(c(Qe));kt.__click=[Wl];var vt=n(kt,2);vt.__click=[Yl],Z(()=>D(We,a(G))),f(ue,Ke)},$$slots:{actions:!0,default:!0}});var ba=n(Ot,2);const ga=ht(()=>a(q)==="reauth"?"Verify it's you":"Create new password");va(ba,{get open(){return a(y)},get title(){return a(ga)},onclose:()=>o(y,!1),children:(he,ue)=>{var Ue=Na(),Ke=me(Ue);{var ke=Qe=>{var kt=Ql(),vt=me(kt),Mt=n(c(vt)),sa=c(Mt),ra=n(vt,2),pt=c(ra);et(pt,{id:"reauthPw",label:"Current Password",type:"password",get error(){return a(J)},required:!0,get value(){return a(I)},set value(Xe){o(I,Xe,!0)}});var Dt=n(pt,2),nt=c(Dt);te(nt,{variant:"tonal",onclick:()=>o(y,!1),children:(Xe,Ht)=>{var St=ne("Cancel");f(Xe,St)},$$slots:{default:!0}});var oa=n(nt,2);te(oa,{type:"submit",get loading(){return a(le)},children:(Xe,Ht)=>{var St=ne("Continue");f(Xe,St)},$$slots:{default:!0}}),Z(()=>D(sa,a(i).email)),xt("submit",ra,Pe),f(Qe,kt)},We=Qe=>{var kt=Xl(),vt=n(me(kt),2),Mt=c(vt);et(Mt,{id:"newPw",label:"New Password",type:"password",required:!0,get value(){return a(se)},set value(nt){o(se,nt,!0)}});var sa=n(Mt,2);et(sa,{id:"confirmPw",label:"Confirm New Password",type:"password",get error(){return a(J)},required:!0,get value(){return a(E)},set value(nt){o(E,nt,!0)}});var ra=n(sa,2),pt=c(ra);te(pt,{variant:"tonal",onclick:()=>o(y,!1),children:(nt,oa)=>{var Xe=ne("Cancel");f(nt,Xe)},$$slots:{default:!0}});var Dt=n(pt,2);te(Dt,{type:"submit",get loading(){return a(le)},children:(nt,oa)=>{var Xe=ne("Change password");f(nt,Xe)},$$slots:{default:!0}}),xt("submit",vt,Fe),f(Qe,kt)};$(Ke,Qe=>{a(q)==="reauth"?Qe(ke):Qe(We,!1)})}f(he,Ue)},$$slots:{default:!0}});var Ia=n(ba,2);va(Ia,{get open(){return a(Se)},get title(){return a(L)},onclose:()=>o(Se,!1),actions:ue=>{te(ue,{onclick:()=>o(Se,!1),children:(Ue,Ke)=>{var ke=ne("OK");f(Ue,ke)},$$slots:{default:!0}})},children:(ue,Ue)=>{var Ke=Zl(),ke=c(Ke);Z(()=>D(ke,a(Q))),f(ue,Ke)},$$slots:{actions:!0,default:!0}}),Z((he,ue,Ue,Ke,ke,We,Qe,kt,vt,Mt)=>{N=Ve(M,1,"mobile-scrim svelte-xm0hg5",null,N,he),O=Ve(R,1,"sidebar svelte-xm0hg5",null,O,ue),fe=Ve(ee,1,"nav-item svelte-xm0hg5",null,fe,Ue),pe=Ve(Re,1,"material-symbols-rounded",null,pe,Ke),qe=Ve(ye,1,"nav-item svelte-xm0hg5",null,qe,ke),U=Ve(ie,1,"material-symbols-rounded",null,U,We),ve=Ve(B,1,"nav-item svelte-xm0hg5",null,ve,Qe),Te=Ve(F,1,"material-symbols-rounded",null,Te,kt),C=Ve(W,1,"nav-item svelte-xm0hg5",null,C,vt),ce=Ve(H,1,"material-symbols-rounded",null,ce,Mt)},[()=>({open:a(r)}),()=>({open:a(r)}),()=>({active:a(s)==="overview"}),()=>({filled:a(s)==="overview"}),()=>({active:a(s)==="personal"}),()=>({filled:a(s)==="personal"}),()=>({active:a(s)==="security"}),()=>({filled:a(s)==="security"}),()=>({active:a(s)==="apps"}),()=>({filled:a(s)==="apps"})]),f(e,xe),$t()}aa(["click","change"]);var ac=S('<span class="material-symbols-rounded" style="font-size: 18px;">arrow_back</span> Dashboard',1),sc=S('<span class="material-symbols-rounded" style="font-size: 18px;">menu_book</span> Documentation',1),rc=S('<span class="material-symbols-rounded" style="font-size: 18px;">add</span> New Application',1),oc=S('<p class="err-text svelte-4uib2e" style="margin-bottom: 16px;"> </p>'),ic=S('<div class="center-loading svelte-4uib2e"><!></div>'),nc=S('<div class="card empty svelte-4uib2e"><span class="material-symbols-rounded" style="font-size: 40px; opacity: 0.5;">code</span> <h3>No OAuth applications yet</h3> <p class="muted svelte-4uib2e">Create your first app to integrate Sign in with JoshAtticusID.</p> <!></div>'),lc=S('<img class="app-icon-preview svelte-4uib2e">'),cc=S('<div class="meta-row svelte-4uib2e"><span class="meta-label svelte-4uib2e">Sign-in URL</span> <code class="svelte-4uib2e"> </code></div>'),uc=(e,t,s)=>t(a(s).id,e),dc=S('<div class="card app-card svelte-4uib2e"><div class="app-header svelte-4uib2e"><div class="app-title-wrap svelte-4uib2e"><!> <h3 class="svelte-4uib2e"> <!></h3></div> <span class="muted small svelte-4uib2e"> </span></div> <div class="meta-row svelte-4uib2e"><span class="meta-label svelte-4uib2e">Client ID</span> <code class="svelte-4uib2e"> </code></div> <div class="meta-row svelte-4uib2e"><span class="meta-label svelte-4uib2e">Redirect URIs</span> <code class="svelte-4uib2e"> </code></div> <!> <div class="card-actions svelte-4uib2e"><!> <label class="icon-upload-btn svelte-4uib2e"><input type="file" accept="image/png" hidden> <span> </span></label> <!> <!></div></div>'),vc=S('<div class="apps-grid svelte-4uib2e"></div>'),pc=S('<span class="material-symbols-rounded" style="font-size: 18px;">menu_book</span> Open Full Docs',1),fc=()=>be.navigate("/developer/docs#creating-app"),_c=()=>be.navigate("/developer/docs#verification"),hc=()=>be.navigate("/developer/docs#oauth-flow"),mc=()=>be.navigate("/developer/docs#apps-launcher"),bc=S('<section class="apps-section"><!></section> <section class="card docs-card svelte-4uib2e"><div class="docs-card-header svelte-4uib2e"><div><h3 class="svelte-4uib2e">Developer Documentation</h3> <p class="muted svelte-4uib2e" style="margin: 4px 0 0;">Full guides for app setup, verification, OAuth 2.0 + PKCE, OpenID Connect, token management, and the Apps Launcher API.</p></div> <!></div> <div class="docs-quick-links svelte-4uib2e"><button type="button" class="docs-link-tile svelte-4uib2e"><span class="material-symbols-rounded svelte-4uib2e">add_box</span> <div><strong class="svelte-4uib2e">Creating an App</strong> <span class="svelte-4uib2e">Fields, redirect URIs, icons &amp; secrets</span></div></button> <button type="button" class="docs-link-tile svelte-4uib2e"><span class="material-symbols-rounded svelte-4uib2e">verified</span> <div><strong class="svelte-4uib2e">Verification &amp; Featured</strong> <span class="svelte-4uib2e">Requirements, badges &amp; launcher eligibility</span></div></button> <button type="button" class="docs-link-tile svelte-4uib2e"><span class="material-symbols-rounded svelte-4uib2e">lock</span> <div><strong class="svelte-4uib2e">OAuth 2.0 &amp; OIDC</strong> <span class="svelte-4uib2e">PKCE, JWKS, scopes, tokens &amp; UserInfo</span></div></button> <button type="button" class="docs-link-tile svelte-4uib2e"><span class="material-symbols-rounded svelte-4uib2e">apps</span> <div><strong class="svelte-4uib2e">Apps Launcher API</strong> <span class="svelte-4uib2e">Integrate the 9-dot switcher for verified apps</span></div></button></div></section>',1),gc=S('<p class="err-text svelte-4uib2e"> </p>'),wc=S('<form class="stack-form svelte-4uib2e"><!> <!> <!> <!> <div class="textarea-group svelte-4uib2e"><label for="uris" class="svelte-4uib2e">Redirect URIs (one per line)</label> <textarea id="uris" rows="3" placeholder="https://example.com/callback" class="svelte-4uib2e"></textarea></div> <!> <div class="dialog-btns svelte-4uib2e"><!> <!></div></form>'),yc=S('<p>Copy your client secret now — it will not be shown again.</p> <div class="meta-row svelte-4uib2e"><span class="meta-label svelte-4uib2e">Client ID</span> <code class="svelte-4uib2e"> </code></div> <div class="meta-row svelte-4uib2e" style="margin-top: 12px;"><span class="meta-label svelte-4uib2e">Client Secret</span> <code class="svelte-4uib2e"> </code></div>',1),kc=S("<!> <!>",1),Sc=S('<p style="margin-top: 0;">Are you sure you want to delete <strong> </strong>?</p> <p style="margin-bottom: 0;"><strong>Warning:</strong> This action cannot be undone and will immediately revoke access for all users.</p>',1),xc=S('<p style="margin-top: 0;">Are you sure you want to regenerate the client secret for <strong> </strong>?</p> <p style="margin-bottom: 0;"><strong>Warning:</strong> This action cannot be undone. Your previous client secret will immediately stop working, and any applications using it will need to be updated.</p>',1),qc=S('<p class="err-text svelte-4uib2e" style="margin-top: 12px;"> </p>'),Tc=S("<!> <!>",1),Ec=S('<div class="page-wrap svelte-4uib2e"><header class="top-bar svelte-4uib2e"><div class="bar-left svelte-4uib2e"><!> <h1 class="wordmark svelte-4uib2e">Developer Portal</h1></div> <div class="bar-right svelte-4uib2e"><!> <!> <!></div></header> <!> <!></div> <!> <!> <!>',1);function Rc(e,t){Pt(t,!0);let s=x(!0),r=x(at([])),u=x(!1),i=x(null),h=x(""),g=x(""),k=x(""),m=x(""),b=x(""),w=x(""),l=x(!1),v=x(""),d=x(!1),p=x(""),_=x(""),A=x(null),T=x(null),y=x(!1),q=x("");async function I(){if(!fa()){be.navigate("/?reason=invalid_token",{replace:!0});return}o(s,!0);try{const P=await Je("/account/developer/apps");if(P.status===401){be.navigate("/?reason=expired_token",{replace:!0});return}if(P.ok){const V=await P.json();o(r,V.apps||[],!0)}}finally{o(s,!1)}}function se(){o(i,null),o(h,""),o(g,""),o(k,""),o(m,""),o(b,""),o(w,""),o(u,!0)}function E(P){o(i,P.id,!0),o(h,P.name||"",!0),o(g,P.short_name||"",!0),o(k,P.website||"",!0),o(m,P.signin_url||"",!0),o(b,(P.redirect_uri||"").split(",").join(`
`),!0),o(w,""),o(u,!0)}async function J(P,V){var ee;const M=V.target,N=(ee=M.files)==null?void 0:ee[0];if(!N)return;o(v,"");const R=new FormData;R.append("file",N);const O=await Je(`/account/developer/apps/${P}/icon`,{method:"POST",body:R}),X=await O.json().catch(()=>({}));M.value="",O.ok?await I():o(v,X.message||"Icon upload failed (must be a 1:1 square PNG).",!0)}async function le(P){P.preventDefault(),o(w,"");const V=a(b).split(/[\n,]/).map(M=>M.trim()).filter(Boolean);if(!a(h).trim()||V.length===0){o(w,"Application name and at least one redirect URI are required.");return}o(l,!0);try{const M=a(i)?`/account/developer/apps/${a(i)}`:"/account/developer/apps",N=a(i)?"PUT":"POST",R=await Je(M,{method:N,headers:{"Content-Type":"application/json"},body:JSON.stringify({name:a(h).trim(),short_name:a(g).trim(),redirect_uris:V,website:a(k).trim(),signin_url:a(m).trim()})}),O=await R.json().catch(()=>({}));if(!R.ok){o(w,O.message||"Could not save application.",!0);return}o(u,!1);const X=O.app||O;!a(i)&&X.client_secret&&(o(p,X.client_id,!0),o(_,X.client_secret,!0),o(d,!0)),await I()}finally{o(l,!1)}}function re(P,V){o(A,P,!0),o(T,V,!0),o(q,"")}function G(){a(y)||(o(A,null),o(T,null),o(q,""))}async function Se(){if(!(!a(A)||!a(T))){o(y,!0),o(q,"");try{if(a(A)==="regenerate"){const P=await Je(`/account/developer/apps/${a(T).id}/regenerate-secret`,{method:"POST"}),V=await P.json().catch(()=>({}));if(!P.ok){o(q,V.message||"Could not regenerate client secret.",!0);return}o(p,a(T).client_id,!0),o(_,V.client_secret,!0),o(A,null),o(T,null),o(d,!0)}else if(a(A)==="delete"){const P=a(T).id,V=await Je(`/account/developer/apps/${P}`,{method:"DELETE"}),M=await V.json().catch(()=>({}));if(!V.ok){o(q,M.message||"Could not delete application.",!0);return}o(r,a(r).filter(N=>N.id!==P),!0),o(A,null),o(T,null)}}finally{o(y,!1)}}}ma(()=>{document.title="Developer Portal - JoshAtticusID",I()});var L=Ec(),Q=me(L),ae=c(Q),de=c(ae),we=c(de);te(we,{variant:"tonal",onclick:()=>be.navigate("/dashboard"),children:(P,V)=>{var M=ac();f(P,M)},$$slots:{default:!0}});var Ce=n(de,2),Oe=c(Ce);te(Oe,{variant:"tonal",onclick:()=>be.navigate("/developer/docs"),children:(P,V)=>{var M=sc();f(P,M)},$$slots:{default:!0}});var je=n(Oe,2);te(je,{onclick:se,children:(P,V)=>{var M=rc();f(P,M)},$$slots:{default:!0}});var ge=n(je,2);Za(ge,{});var Ae=n(ae,2);{var Pe=P=>{var V=oc(),M=c(V);Z(()=>D(M,a(v))),f(P,V)};$(Ae,P=>{a(v)&&P(Pe)})}var Fe=n(Ae,2);{var Ee=P=>{var V=ic(),M=c(V);Xs(M,{size:36}),f(P,V)},j=P=>{var V=bc(),M=me(V),N=c(M);{var R=U=>{var B=nc(),ve=n(c(B),6);te(ve,{onclick:se,children:(F,Te)=>{var W=ne("Create Application");f(F,W)},$$slots:{default:!0}}),f(U,B)},O=U=>{var B=vc();wt(B,21,()=>a(r),gt,(ve,F)=>{var Te=dc(),W=c(Te),C=c(W),H=c(C);{var ce=ke=>{var We=lc();Z(()=>{Le(We,"src",`/static/uploads/${a(F).icon}`),Le(We,"alt",a(F).name)}),f(ke,We)};$(H,ke=>{a(F).icon&&ke(ce)})}var Y=n(H,2),$e=c(Y),_e=n($e);{var De=ke=>{is(ke)};$(_e,ke=>{a(F).verified&&ke(De)})}var Be=n(C,2),Ge=c(Be),it=n(W,2),dt=n(c(it),2),qt=c(dt),rt=n(it,2),Bt=n(c(rt),2),Nt=c(Bt),Vt=n(rt,2);{var Tt=ke=>{var We=cc(),Qe=n(c(We),2),kt=c(Qe);Z(()=>D(kt,a(F).signin_url)),f(ke,We)};$(Vt,ke=>{a(F).signin_url&&ke(Tt)})}var Ot=n(Vt,2),ba=c(Ot);te(ba,{variant:"tonal",onclick:()=>E(a(F)),children:(ke,We)=>{var Qe=ne("Edit");f(ke,Qe)},$$slots:{default:!0}});var ga=n(ba,2),Ia=c(ga);Ia.__change=[uc,J,F];var he=n(Ia,2),ue=c(he),Ue=n(ga,2);te(Ue,{variant:"outlined",onclick:()=>re("regenerate",a(F)),children:(ke,We)=>{var Qe=ne("Regenerate Secret");f(ke,Qe)},$$slots:{default:!0}});var Ke=n(Ue,2);te(Ke,{variant:"danger",onclick:()=>re("delete",a(F)),children:(ke,We)=>{var Qe=ne("Delete");f(ke,Qe)},$$slots:{default:!0}}),Z(ke=>{D($e,a(F).name),D(Ge,`Created ${ke??""}`),D(qt,a(F).client_id),D(Nt,a(F).redirect_uri),D(ue,a(F).icon?"Change 1:1 PNG":"Upload 1:1 PNG")},[()=>Fa(a(F).created_at)]),f(ve,Te)}),f(U,B)};$(N,U=>{a(r).length===0?U(R):U(O,!1)})}var X=n(M,2),ee=c(X),fe=n(c(ee),2);te(fe,{onclick:()=>be.navigate("/developer/docs"),children:(U,B)=>{var ve=pc();f(U,ve)},$$slots:{default:!0}});var Re=n(ee,2),pe=c(Re);pe.__click=[fc];var ye=n(pe,2);ye.__click=[_c];var qe=n(ye,2);qe.__click=[hc];var ie=n(qe,2);ie.__click=[mc],f(P,V)};$(Fe,P=>{a(s)?P(Ee):P(j,!1)})}var z=n(Q,2);const oe=ht(()=>a(i)?"Edit Application":"New OAuth Application");va(z,{get open(){return a(u)},get title(){return a(oe)},onclose:()=>o(u,!1),children:(P,V)=>{var M=wc(),N=c(M);et(N,{id:"appName",label:"Application Name",required:!0,get value(){return a(h)},set value(U){o(h,U,!0)}});var R=n(N,2);et(R,{id:"appShortName",label:"Short Name (for Apps Launcher, optional)",maxlength:30,get value(){return a(g)},set value(U){o(g,U,!0)}});var O=n(R,2);et(O,{id:"appWebsite",label:"Website URL (must match a redirect domain for launcher)",get value(){return a(k)},set value(U){o(k,U,!0)}});var X=n(O,2);et(X,{id:"appSigninUrl",label:"Sign-in URL (e.g. https://example.com/auth/joshatticus)",get value(){return a(m)},set value(U){o(m,U,!0)}});var ee=n(X,2),fe=n(c(ee),2),Re=n(ee,2);{var pe=U=>{var B=gc(),ve=c(B);Z(()=>D(ve,a(w))),f(U,B)};$(Re,U=>{a(w)&&U(pe)})}var ye=n(Re,2),qe=c(ye);te(qe,{variant:"tonal",onclick:()=>o(u,!1),children:(U,B)=>{var ve=ne("Cancel");f(U,ve)},$$slots:{default:!0}});var ie=n(qe,2);te(ie,{type:"submit",get loading(){return a(l)},children:(U,B)=>{var ve=ne("Save");f(U,ve)},$$slots:{default:!0}}),xt("submit",M,le),Qs(fe,()=>a(b),U=>o(b,U)),f(P,M)},$$slots:{default:!0}});var Ie=n(z,2);va(Ie,{get open(){return a(d)},title:"Client Credentials",onclose:()=>o(d,!1),actions:V=>{te(V,{onclick:()=>o(d,!1),children:(M,N)=>{var R=ne("Done");f(M,R)},$$slots:{default:!0}})},children:(V,M)=>{var N=yc(),R=n(me(N),2),O=n(c(R),2),X=c(O),ee=n(R,2),fe=n(c(ee),2),Re=c(fe);Z(()=>{D(X,a(p)),D(Re,a(_))}),f(V,N)},$$slots:{actions:!0,default:!0}});var xe=n(Ie,2);const Ne=ht(()=>a(A)!==null),K=ht(()=>a(A)==="delete"?"Delete Application?":"Regenerate Client Secret?");va(xe,{get open(){return a(Ne)},get title(){return a(K)},onclose:G,actions:V=>{var M=kc(),N=me(M);te(N,{variant:"tonal",get disabled(){return a(y)},onclick:G,children:(O,X)=>{var ee=ne("Cancel");f(O,ee)},$$slots:{default:!0}});var R=n(N,2);te(R,{variant:"danger",get loading(){return a(y)},onclick:Se,children:(O,X)=>{var ee=ne();Z(()=>D(ee,a(A)==="delete"?"Delete Application":"Regenerate Secret")),f(O,ee)},$$slots:{default:!0}}),f(V,M)},children:(V,M)=>{var N=Tc(),R=me(N);{var O=Re=>{var pe=Sc(),ye=me(pe),qe=n(c(ye)),ie=c(qe);Z(()=>{var U;return D(ie,(U=a(T))==null?void 0:U.name)}),f(Re,pe)},X=(Re,pe)=>{{var ye=qe=>{var ie=xc(),U=me(ie),B=n(c(U)),ve=c(B);Z(()=>{var F;return D(ve,(F=a(T))==null?void 0:F.name)}),f(qe,ie)};$(Re,qe=>{a(A)==="regenerate"&&qe(ye)},pe)}};$(R,Re=>{a(A)==="delete"?Re(O):Re(X,!1)})}var ee=n(R,2);{var fe=Re=>{var pe=qc(),ye=c(pe);Z(()=>D(ye,a(q))),f(Re,pe)};$(ee,Re=>{a(q)&&Re(fe)})}f(V,N)},$$slots:{actions:!0,default:!0}}),f(e,L),$t()}aa(["change","click"]);const cs=[{id:"node",label:"Node.js",framework:"Node.js · Express",pkce:`import crypto from 'node:crypto';

const state = crypto.randomBytes(16).toString('hex');
const codeVerifier = crypto.randomBytes(32).toString('base64url');
const codeChallenge = crypto
  .createHash('sha256')
  .update(codeVerifier)
  .digest('base64url');`,idTokenVerify:`import { createRemoteJWKSet, jwtVerify } from 'jose';

const JWKS = createRemoteJWKSet(new URL('https://id.joshattic.us/oauth/jwks'));

const { payload } = await jwtVerify(idToken, JWKS, {
  issuer: 'https://id.joshattic.us',
  audience: process.env.JOSHATTICUS_CLIENT_ID
});`,launcher:`const res = await fetch('https://id.joshattic.us/oauth/launcher-apps', {
  headers: {
    Authorization: \`Bearer \${userOAuthAccessToken}\`
  }
});
const { linked, featured } = await res.json();`,full:`import crypto from 'node:crypto';
import express from 'express';
import session from 'express-session';

const app = express();
const ISSUER = 'https://id.joshattic.us';
const CLIENT_ID = process.env.JOSHATTICUS_CLIENT_ID;
const CLIENT_SECRET = process.env.JOSHATTICUS_CLIENT_SECRET;
const REDIRECT_URI = 'https://yourapp.example/auth/callback';

app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: true }
}));

// Register this route as your app's Sign-in URL
app.get('/auth/joshatticus', (req, res) => {
  const state = crypto.randomBytes(16).toString('hex');
  const codeVerifier = crypto.randomBytes(32).toString('base64url');
  const codeChallenge = crypto.createHash('sha256').update(codeVerifier).digest('base64url');

  req.session.oauthState = state;
  req.session.codeVerifier = codeVerifier;

  const params = new URLSearchParams({
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    response_type: 'code',
    scope: 'openid email name profile_picture',
    state,
    code_challenge: codeChallenge,
    code_challenge_method: 'S256'
  });

  res.redirect(\`\${ISSUER}/oauth/authorize?\${params}\`);
});

app.get('/auth/callback', async (req, res) => {
  const { code, state } = req.query;
  const expectedState = req.session.oauthState;
  const codeVerifier = req.session.codeVerifier;
  delete req.session.oauthState;
  delete req.session.codeVerifier;

  if (!code || !state || !expectedState ||
      state.length !== expectedState.length ||
      !crypto.timingSafeEqual(Buffer.from(state), Buffer.from(expectedState))) {
    return res.status(400).send('Invalid OAuth state');
  }

  const basic = Buffer.from(\`\${CLIENT_ID}:\${CLIENT_SECRET}\`).toString('base64');
  const tokenRes = await fetch(\`\${ISSUER}/oauth/token\`, {
    method: 'POST',
    headers: {
      Authorization: \`Basic \${basic}\`,
      'Content-Type': 'application/x-www-form-urlencoded'
    },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: REDIRECT_URI,
      code_verifier: codeVerifier
    })
  });

  if (!tokenRes.ok) return res.status(401).send('Token exchange failed');
  const tokens = await tokenRes.json();

  const userRes = await fetch(\`\${ISSUER}/oauth/userinfo\`, {
    headers: { Authorization: \`Bearer \${tokens.access_token}\` }
  });
  const profile = await userRes.json();

  req.session.user = {
    sub: profile.sub,
    name: profile.name,
    email: profile.email,
    picture: profile.picture
  };
  req.session.accessToken = tokens.access_token;

  res.redirect('/dashboard');
});

app.get('/api/launcher-apps', async (req, res) => {
  if (!req.session.accessToken) return res.status(401).json({ error: 'Not signed in' });
  const r = await fetch(\`\${ISSUER}/oauth/launcher-apps\`, {
    headers: { Authorization: \`Bearer \${req.session.accessToken}\` }
  });
  res.status(r.status).json(await r.json());
});`},{id:"ts",label:"TypeScript",framework:"TypeScript · Express",pkce:`import crypto from 'node:crypto';

const state: string = crypto.randomBytes(16).toString('hex');
const codeVerifier: string = crypto.randomBytes(32).toString('base64url');
const codeChallenge: string = crypto
  .createHash('sha256')
  .update(codeVerifier)
  .digest('base64url');`,idTokenVerify:`import { createRemoteJWKSet, jwtVerify, type JWTPayload } from 'jose';

interface IdClaims extends JWTPayload {
  sub: string;
  name?: string;
  email?: string;
  email_verified?: boolean;
  birthdate?: string;
  picture?: string;
}

const JWKS = createRemoteJWKSet(new URL('https://id.joshattic.us/oauth/jwks'));

const { payload } = await jwtVerify<IdClaims>(idToken, JWKS, {
  issuer: 'https://id.joshattic.us',
  audience: process.env.JOSHATTICUS_CLIENT_ID!
});`,launcher:`interface LauncherApp {
  id: string;
  name: string;
  short_name: string | null;
  icon: string;
  url: string;
  website: string;
  signin_url: string | null;
  verified: boolean;
  featured: boolean;
  last_used: string | null;
  created_at: string | null;
}

const res = await fetch('https://id.joshattic.us/oauth/launcher-apps', {
  headers: { Authorization: \`Bearer \${accessToken}\` }
});
const data: { linked: LauncherApp[]; featured: LauncherApp[] } = await res.json();`,full:`import crypto from 'node:crypto';
import express, { type Request, type Response } from 'express';
import session from 'express-session';

declare module 'express-session' {
  interface SessionData {
    oauthState?: string;
    codeVerifier?: string;
    accessToken?: string;
    user?: { sub: string; name?: string; email?: string; picture?: string };
  }
}

const app = express();
const ISSUER = 'https://id.joshattic.us';
const CLIENT_ID = process.env.JOSHATTICUS_CLIENT_ID!;
const CLIENT_SECRET = process.env.JOSHATTICUS_CLIENT_SECRET!;
const REDIRECT_URI = 'https://yourapp.example/auth/callback';

app.use(session({
  secret: process.env.SESSION_SECRET!,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: true }
}));

app.get('/auth/joshatticus', (req: Request, res: Response) => {
  const state = crypto.randomBytes(16).toString('hex');
  const codeVerifier = crypto.randomBytes(32).toString('base64url');
  const codeChallenge = crypto.createHash('sha256').update(codeVerifier).digest('base64url');

  req.session.oauthState = state;
  req.session.codeVerifier = codeVerifier;

  const params = new URLSearchParams({
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    response_type: 'code',
    scope: 'openid email name profile_picture',
    state,
    code_challenge: codeChallenge,
    code_challenge_method: 'S256'
  });

  res.redirect(\`\${ISSUER}/oauth/authorize?\${params}\`);
});

app.get('/auth/callback', async (req: Request, res: Response) => {
  const code = String(req.query.code || '');
  const state = String(req.query.state || '');
  const expectedState = req.session.oauthState;
  const codeVerifier = req.session.codeVerifier || '';
  delete req.session.oauthState;
  delete req.session.codeVerifier;

  if (!code || !expectedState ||
      state.length !== expectedState.length ||
      !crypto.timingSafeEqual(Buffer.from(state), Buffer.from(expectedState))) {
    res.status(400).send('Invalid OAuth state');
    return;
  }

  const basic = Buffer.from(\`\${CLIENT_ID}:\${CLIENT_SECRET}\`).toString('base64');
  const tokenRes = await fetch(\`\${ISSUER}/oauth/token\`, {
    method: 'POST',
    headers: {
      Authorization: \`Basic \${basic}\`,
      'Content-Type': 'application/x-www-form-urlencoded'
    },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: REDIRECT_URI,
      code_verifier: codeVerifier
    })
  });

  if (!tokenRes.ok) {
    res.status(401).send('Token exchange failed');
    return;
  }
  const tokens = (await tokenRes.json()) as { access_token: string; id_token?: string };

  const userRes = await fetch(\`\${ISSUER}/oauth/userinfo\`, {
    headers: { Authorization: \`Bearer \${tokens.access_token}\` }
  });
  const profile = (await userRes.json()) as {
    sub: string;
    name?: string;
    email?: string;
    picture?: string;
  };

  req.session.user = profile;
  req.session.accessToken = tokens.access_token;
  res.redirect('/dashboard');
});

app.get('/api/launcher-apps', async (req: Request, res: Response) => {
  if (!req.session.accessToken) {
    res.status(401).json({ error: 'Not signed in' });
    return;
  }
  const r = await fetch(\`\${ISSUER}/oauth/launcher-apps\`, {
    headers: { Authorization: \`Bearer \${req.session.accessToken}\` }
  });
  res.status(r.status).json(await r.json());
});`},{id:"python",label:"Python",framework:"Python · Flask",pkce:`import base64, hashlib, secrets

state = secrets.token_hex(16)
code_verifier = secrets.token_urlsafe(48)
digest = hashlib.sha256(code_verifier.encode('ascii')).digest()
code_challenge = base64.urlsafe_b64encode(digest).rstrip(b'=').decode('utf-8')`,idTokenVerify:`import os
import jwt
from jwt import PyJWKClient

jwks_client = PyJWKClient('https://id.joshattic.us/oauth/jwks')
signing_key = jwks_client.get_signing_key_from_jwt(id_token)

payload = jwt.decode(
    id_token,
    signing_key.key,
    algorithms=['RS256'],
    issuer='https://id.joshattic.us',
    audience=os.environ['JOSHATTICUS_CLIENT_ID'],
)`,launcher:`import requests

res = requests.get(
    'https://id.joshattic.us/oauth/launcher-apps',
    headers={'Authorization': f'Bearer {access_token}'},
    timeout=10,
)
data = res.json()  # {"linked": [...], "featured": [...]}`,full:`import base64, hashlib, hmac, os, secrets
from urllib.parse import urlencode
import requests
from flask import Flask, jsonify, redirect, request, session

app = Flask(__name__)
app.secret_key = os.environ['SESSION_SECRET']

ISSUER = 'https://id.joshattic.us'
CLIENT_ID = os.environ['JOSHATTICUS_CLIENT_ID']
CLIENT_SECRET = os.environ['JOSHATTICUS_CLIENT_SECRET']
REDIRECT_URI = 'https://yourapp.example/auth/callback'

# Register this route as your app's Sign-in URL
@app.route('/auth/joshatticus')
def signin():
    state = secrets.token_hex(16)
    code_verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(code_verifier.encode('ascii')).digest()
    code_challenge = base64.urlsafe_b64encode(digest).rstrip(b'=').decode('utf-8')

    session['oauth_state'] = state
    session['code_verifier'] = code_verifier

    params = urlencode({
        'client_id': CLIENT_ID,
        'redirect_uri': REDIRECT_URI,
        'response_type': 'code',
        'scope': 'openid email name profile_picture',
        'state': state,
        'code_challenge': code_challenge,
        'code_challenge_method': 'S256',
    })
    return redirect(f'{ISSUER}/oauth/authorize?{params}')

@app.route('/auth/callback')
def callback():
    code = request.args.get('code', '')
    state = request.args.get('state', '')
    expected_state = session.pop('oauth_state', None)
    code_verifier = session.pop('code_verifier', None)

    if not code or not expected_state or not hmac.compare_digest(state, expected_state):
        return 'Invalid OAuth state', 400

    token_res = requests.post(
        f'{ISSUER}/oauth/token',
        auth=(CLIENT_ID, CLIENT_SECRET),
        data={
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': REDIRECT_URI,
            'code_verifier': code_verifier,
        },
        timeout=10,
    )
    if not token_res.ok:
        return 'Token exchange failed', 401
    tokens = token_res.json()

    user_res = requests.get(
        f'{ISSUER}/oauth/userinfo',
        headers={'Authorization': f"Bearer {tokens['access_token']}"},
        timeout=10,
    )
    profile = user_res.json()

    session['user'] = {
        'sub': profile['sub'],
        'name': profile.get('name'),
        'email': profile.get('email'),
        'picture': profile.get('picture'),
    }
    session['access_token'] = tokens['access_token']
    return redirect('/dashboard')

@app.route('/api/launcher-apps')
def launcher_apps():
    token = session.get('access_token')
    if not token:
        return jsonify({'error': 'Not signed in'}), 401
    r = requests.get(
        f'{ISSUER}/oauth/launcher-apps',
        headers={'Authorization': f'Bearer {token}'},
        timeout=10,
    )
    return jsonify(r.json()), r.status_code`},{id:"go",label:"Go",framework:"Go · net/http",pkce:`package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
)

func generateOAuthParams() (state, verifier, challenge string) {
	sb := make([]byte, 16)
	rand.Read(sb)
	state = hex.EncodeToString(sb)

	vb := make([]byte, 32)
	rand.Read(vb)
	verifier = base64.RawURLEncoding.EncodeToString(vb)

	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return
}`,idTokenVerify:`import (
	"context"
	"os"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

set, err := jwk.Fetch(ctx, "https://id.joshattic.us/oauth/jwks")
tok, err := jwt.Parse(
	[]byte(idToken),
	jwt.WithKeySet(set),
	jwt.WithIssuer("https://id.joshattic.us"),
	jwt.WithAudience(os.Getenv("JOSHATTICUS_CLIENT_ID")),
	jwt.WithValidate(true),
)`,launcher:`req, _ := http.NewRequest("GET", "https://id.joshattic.us/oauth/launcher-apps", nil)
req.Header.Set("Authorization", "Bearer "+accessToken)

resp, err := http.DefaultClient.Do(req)
defer resp.Body.Close()`,full:`package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
)

const (
	issuer      = "https://id.joshattic.us"
	redirectURI = "https://yourapp.example/auth/callback"
)

var (
	clientID     = os.Getenv("JOSHATTICUS_CLIENT_ID")
	clientSecret = os.Getenv("JOSHATTICUS_CLIENT_SECRET")
)

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func randBase64URL(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Register this route as your app's Sign-in URL
func signinHandler(w http.ResponseWriter, r *http.Request) {
	state := randHex(16)
	verifier := randBase64URL(32)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	http.SetCookie(w, &http.Cookie{Name: "oauth_state", Value: state, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	http.SetCookie(w, &http.Cookie{Name: "pkce_verifier", Value: verifier, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})

	q := url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"response_type":         {"code"},
		"scope":                 {"openid email name profile_picture"},
		"state":                 {state},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	http.Redirect(w, r, issuer+"/oauth/authorize?"+q.Encode(), http.StatusFound)
}

func callbackHandler(w http.ResponseWriter, r *http.Request) {
	stateCookie, err1 := r.Cookie("oauth_state")
	verifierCookie, err2 := r.Cookie("pkce_verifier")
	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")

	if err1 != nil || err2 != nil || code == "" ||
		subtle.ConstantTimeCompare([]byte(state), []byte(stateCookie.Value)) != 1 {
		http.Error(w, "Invalid OAuth state", http.StatusBadRequest)
		return
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifierCookie.Value},
	}
	req, _ := http.NewRequest("POST", issuer+"/oauth/token", strings.NewReader(form.Encode()))
	req.SetBasicAuth(clientID, clientSecret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		http.Error(w, "Token exchange failed", http.StatusUnauthorized)
		return
	}
	defer resp.Body.Close()

	var tokens struct {
		AccessToken string \`json:"access_token"\`
		IDToken     string \`json:"id_token"\`
	}
	json.NewDecoder(resp.Body).Decode(&tokens)

	uReq, _ := http.NewRequest("GET", issuer+"/oauth/userinfo", nil)
	uReq.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
	uResp, err := http.DefaultClient.Do(uReq)
	if err != nil {
		http.Error(w, "UserInfo failed", http.StatusBadGateway)
		return
	}
	defer uResp.Body.Close()

	body, _ := io.ReadAll(uResp.Body)
	w.Header().Set("Content-Type", "application/json")
	w.Write(body)
}`},{id:"rust",label:"Rust",framework:"Rust · Axum + reqwest",pkce:`use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::RngCore;
use sha2::{Digest, Sha256};

let mut state_bytes = [0u8; 16];
let mut verifier_bytes = [0u8; 32];
rand::thread_rng().fill_bytes(&mut state_bytes);
rand::thread_rng().fill_bytes(&mut verifier_bytes);

let state = hex::encode(state_bytes);
let code_verifier = URL_SAFE_NO_PAD.encode(verifier_bytes);
let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));`,idTokenVerify:`use jsonwebtoken::{decode, decode_header, jwk::JwkSet, Algorithm, DecodingKey, Validation};

let header = decode_header(&id_token)?;
let kid = header.kid.ok_or("missing kid")?;
let jwks: JwkSet = reqwest::get("https://id.joshattic.us/oauth/jwks").await?.json().await?;
let jwk = jwks.find(&kid).ok_or("key not found")?;

let mut validation = Validation::new(Algorithm::RS256);
validation.set_issuer(&["https://id.joshattic.us"]);
validation.set_audience(&[std::env::var("JOSHATTICUS_CLIENT_ID")?]);

let token_data = decode::<serde_json::Value>(
    &id_token,
    &DecodingKey::from_jwk(jwk)?,
    &validation,
)?;`,launcher:`let resp: serde_json::Value = reqwest::Client::new()
    .get("https://id.joshattic.us/oauth/launcher-apps")
    .bearer_auth(&access_token)
    .send()
    .await?
    .json()
    .await?;`,full:`use axum::{
    extract::Query,
    http::StatusCode,
    response::{IntoResponse, Redirect},
    routing::get,
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::RngCore;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tower_cookies::{Cookie, CookieManagerLayer, Cookies};

const ISSUER: &str = "https://id.joshattic.us";
const REDIRECT_URI: &str = "https://yourapp.example/auth/callback";

async fn signin(cookies: Cookies) -> impl IntoResponse {
    let mut sb = [0u8; 16];
    let mut vb = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut sb);
    rand::thread_rng().fill_bytes(&mut vb);

    let state = hex::encode(sb);
    let verifier = URL_SAFE_NO_PAD.encode(vb);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

    let mut sc = Cookie::new("oauth_state", state.clone());
    sc.set_http_only(true);
    sc.set_path("/");
    cookies.add(sc);

    let mut vc = Cookie::new("pkce_verifier", verifier);
    vc.set_http_only(true);
    vc.set_path("/");
    cookies.add(vc);

    let client_id = std::env::var("JOSHATTICUS_CLIENT_ID").unwrap();
    let url = format!(
        "{ISSUER}/oauth/authorize?client_id={}&redirect_uri={}&response_type=code&scope=openid%20email%20name&state={}&code_challenge={}&code_challenge_method=S256",
        urlencoding::encode(&client_id),
        urlencoding::encode(REDIRECT_URI),
        state,
        challenge
    );
    Redirect::temporary(&url)
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: String,
    state: String,
}

async fn callback(cookies: Cookies, Query(q): Query<CallbackQuery>) -> impl IntoResponse {
    let expected = cookies.get("oauth_state").map(|c| c.value().to_string());
    let verifier = cookies.get("pkce_verifier").map(|c| c.value().to_string());
    if expected.as_deref() != Some(q.state.as_str()) || verifier.is_none() {
        return (StatusCode::BAD_REQUEST, "Invalid OAuth state").into_response();
    }

    let client = reqwest::Client::new();
    let token_res = client
        .post(format!("{ISSUER}/oauth/token"))
        .basic_auth(
            std::env::var("JOSHATTICUS_CLIENT_ID").unwrap(),
            Some(std::env::var("JOSHATTICUS_CLIENT_SECRET").unwrap()),
        )
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", q.code.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", verifier.unwrap().as_str()),
        ])
        .send()
        .await
        .unwrap();

    let tokens: serde_json::Value = token_res.json().await.unwrap();
    let access_token = tokens["access_token"].as_str().unwrap();

    let profile: serde_json::Value = client
        .get(format!("{ISSUER}/oauth/userinfo"))
        .bearer_auth(access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    Json(profile).into_response()
}

pub fn router() -> Router {
    Router::new()
        .route("/auth/joshatticus", get(signin))
        .route("/auth/callback", get(callback))
        .layer(CookieManagerLayer::new())
}`},{id:"php",label:"PHP",framework:"PHP · cURL",pkce:`<?php
$state = bin2hex(random_bytes(16));
$codeVerifier = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
$codeChallenge = rtrim(strtr(base64_encode(hash('sha256', $codeVerifier, true)), '+/', '-_'), '=');`,idTokenVerify:`<?php
use Firebase\\JWT\\JWK;
use Firebase\\JWT\\JWT;

$jwks = json_decode(file_get_contents('https://id.joshattic.us/oauth/jwks'), true);
$payload = JWT::decode($idToken, JWK::parseKeySet($jwks));

if ($payload->iss !== 'https://id.joshattic.us' || $payload->aud !== getenv('JOSHATTICUS_CLIENT_ID')) {
    throw new RuntimeException('Invalid ID token claims');
}`,launcher:`<?php
$ch = curl_init('https://id.joshattic.us/oauth/launcher-apps');
curl_setopt_array($ch, [
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_HTTPHEADER => ["Authorization: Bearer {$accessToken}"],
]);
$data = json_decode(curl_exec($ch), true);`,full:`<?php
session_start();

$issuer = 'https://id.joshattic.us';
$clientId = getenv('JOSHATTICUS_CLIENT_ID');
$clientSecret = getenv('JOSHATTICUS_CLIENT_SECRET');
$redirectUri = 'https://yourapp.example/auth/callback.php';

// auth/joshatticus.php (register as your Sign-in URL)
if ($_SERVER['REQUEST_URI'] === '/auth/joshatticus') {
    $state = bin2hex(random_bytes(16));
    $verifier = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
    $challenge = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');

    $_SESSION['oauth_state'] = $state;
    $_SESSION['code_verifier'] = $verifier;

    $query = http_build_query([
        'client_id' => $clientId,
        'redirect_uri' => $redirectUri,
        'response_type' => 'code',
        'scope' => 'openid email name profile_picture',
        'state' => $state,
        'code_challenge' => $challenge,
        'code_challenge_method' => 'S256',
    ]);
    header("Location: {$issuer}/oauth/authorize?{$query}");
    exit;
}

// auth/callback.php
$code = $_GET['code'] ?? '';
$state = $_GET['state'] ?? '';
$expected = $_SESSION['oauth_state'] ?? '';
$verifier = $_SESSION['code_verifier'] ?? '';
unset($_SESSION['oauth_state'], $_SESSION['code_verifier']);

if (!$code || !$expected || !hash_equals($expected, $state)) {
    http_response_code(400);
    exit('Invalid OAuth state');
}

$ch = curl_init("{$issuer}/oauth/token");
curl_setopt_array($ch, [
    CURLOPT_POST => true,
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_USERPWD => "{$clientId}:{$clientSecret}",
    CURLOPT_POSTFIELDS => http_build_query([
        'grant_type' => 'authorization_code',
        'code' => $code,
        'redirect_uri' => $redirectUri,
        'code_verifier' => $verifier,
    ]),
]);
$tokens = json_decode(curl_exec($ch), true);

$ch = curl_init("{$issuer}/oauth/userinfo");
curl_setopt_array($ch, [
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_HTTPHEADER => ["Authorization: Bearer {$tokens['access_token']}"],
]);
$profile = json_decode(curl_exec($ch), true);

$_SESSION['user'] = $profile;
$_SESSION['access_token'] = $tokens['access_token'];
header('Location: /dashboard');`},{id:"ruby",label:"Ruby",framework:"Ruby · Sinatra",pkce:`require 'base64'
require 'digest'
require 'securerandom'

state = SecureRandom.hex(16)
code_verifier = SecureRandom.urlsafe_base64(32)
code_challenge = Base64.urlsafe_encode64(Digest::SHA256.digest(code_verifier), padding: false)`,idTokenVerify:`require 'json'
require 'jwt'
require 'net/http'

jwks = JSON.parse(Net::HTTP.get(URI('https://id.joshattic.us/oauth/jwks')))
payload, = JWT.decode(
  id_token,
  nil,
  true,
  algorithms: ['RS256'],
  jwks: jwks,
  iss: 'https://id.joshattic.us',
  verify_iss: true,
  aud: ENV.fetch('JOSHATTICUS_CLIENT_ID'),
  verify_aud: true
)`,launcher:`uri = URI('https://id.joshattic.us/oauth/launcher-apps')
req = Net::HTTP::Get.new(uri)
req['Authorization'] = "Bearer #{access_token}"
res = Net::HTTP.start(uri.hostname, uri.port, use_ssl: true) { |http| http.request(req) }
data = JSON.parse(res.body)`,full:`require 'base64'
require 'digest'
require 'json'
require 'net/http'
require 'securerandom'
require 'sinatra'

enable :sessions
set :session_secret, ENV.fetch('SESSION_SECRET')

ISSUER = 'https://id.joshattic.us'
CLIENT_ID = ENV.fetch('JOSHATTICUS_CLIENT_ID')
CLIENT_SECRET = ENV.fetch('JOSHATTICUS_CLIENT_SECRET')
REDIRECT_URI = 'https://yourapp.example/auth/callback'

get '/auth/joshatticus' do
  state = SecureRandom.hex(16)
  verifier = SecureRandom.urlsafe_base64(32)
  challenge = Base64.urlsafe_encode64(Digest::SHA256.digest(verifier), padding: false)

  session[:oauth_state] = state
  session[:code_verifier] = verifier

  query = URI.encode_www_form(
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    response_type: 'code',
    scope: 'openid email name profile_picture',
    state: state,
    code_challenge: challenge,
    code_challenge_method: 'S256'
  )
  redirect "#{ISSUER}/oauth/authorize?#{query}"
end

get '/auth/callback' do
  expected = session.delete(:oauth_state)
  verifier = session.delete(:code_verifier)
  halt 400, 'Invalid OAuth state' unless expected && Rack::Utils.secure_compare(params[:state].to_s, expected)

  token_uri = URI("#{ISSUER}/oauth/token")
  req = Net::HTTP::Post.new(token_uri)
  req.basic_auth(CLIENT_ID, CLIENT_SECRET)
  req.set_form_data(
    grant_type: 'authorization_code',
    code: params[:code],
    redirect_uri: REDIRECT_URI,
    code_verifier: verifier
  )
  token_res = Net::HTTP.start(token_uri.hostname, token_uri.port, use_ssl: true) { |h| h.request(req) }
  halt 401, 'Token exchange failed' unless token_res.is_a?(Net::HTTPSuccess)
  tokens = JSON.parse(token_res.body)

  user_uri = URI("#{ISSUER}/oauth/userinfo")
  ureq = Net::HTTP::Get.new(user_uri)
  ureq['Authorization'] = "Bearer #{tokens['access_token']}"
  ures = Net::HTTP.start(user_uri.hostname, user_uri.port, use_ssl: true) { |h| h.request(ureq) }

  session[:user] = JSON.parse(ures.body)
  session[:access_token] = tokens['access_token']
  redirect '/dashboard'
end`},{id:"csharp",label:"C#",framework:"C# · ASP.NET Core",pkce:`using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.WebUtilities;

var state = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
var codeVerifier = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
var codeChallenge = WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier)));`,idTokenVerify:`using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;

var configManager = new ConfigurationManager<OpenIdConnectConfiguration>(
    "https://id.joshattic.us/.well-known/openid-configuration",
    new OpenIdConnectConfigurationRetriever());
var config = await configManager.GetConfigurationAsync();

var principal = new JwtSecurityTokenHandler().ValidateToken(idToken, new TokenValidationParameters
{
    ValidIssuer = "https://id.joshattic.us",
    ValidAudience = Environment.GetEnvironmentVariable("JOSHATTICUS_CLIENT_ID"),
    IssuerSigningKeys = config.SigningKeys
}, out _);`,launcher:`using var req = new HttpRequestMessage(HttpMethod.Get, "https://id.joshattic.us/oauth/launcher-apps");
req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", accessToken);
var res = await httpClient.SendAsync(req);
var json = await res.Content.ReadAsStringAsync();`,full:`using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDistributedMemoryCache();
builder.Services.AddSession(o => { o.Cookie.HttpOnly = true; o.Cookie.SameSite = SameSiteMode.Lax; });
builder.Services.AddHttpClient();

var app = builder.Build();
app.UseSession();

const string Issuer = "https://id.joshattic.us";
const string RedirectUri = "https://yourapp.example/auth/callback";
var clientId = Environment.GetEnvironmentVariable("JOSHATTICUS_CLIENT_ID")!;
var clientSecret = Environment.GetEnvironmentVariable("JOSHATTICUS_CLIENT_SECRET")!;

app.MapGet("/auth/joshatticus", (HttpContext ctx) =>
{
    var state = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
    var verifier = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
    var challenge = WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));

    ctx.Session.SetString("oauth_state", state);
    ctx.Session.SetString("code_verifier", verifier);

    var url = QueryHelpers.AddQueryString($"{Issuer}/oauth/authorize", new Dictionary<string, string?>
    {
        ["client_id"] = clientId,
        ["redirect_uri"] = RedirectUri,
        ["response_type"] = "code",
        ["scope"] = "openid email name profile_picture",
        ["state"] = state,
        ["code_challenge"] = challenge,
        ["code_challenge_method"] = "S256"
    });
    return Results.Redirect(url);
});

app.MapGet("/auth/callback", async (HttpContext ctx, IHttpClientFactory httpFactory, string code, string state) =>
{
    var expected = ctx.Session.GetString("oauth_state");
    var verifier = ctx.Session.GetString("code_verifier");
    ctx.Session.Remove("oauth_state");
    ctx.Session.Remove("code_verifier");

    if (expected is null || !CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(state), Encoding.UTF8.GetBytes(expected)))
        return Results.BadRequest("Invalid OAuth state");

    var http = httpFactory.CreateClient();
    using var tokenReq = new HttpRequestMessage(HttpMethod.Post, $"{Issuer}/oauth/token");
    var basic = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{clientId}:{clientSecret}"));
    tokenReq.Headers.Authorization = new AuthenticationHeaderValue("Basic", basic);
    tokenReq.Content = new FormUrlEncodedContent(new Dictionary<string, string>
    {
        ["grant_type"] = "authorization_code",
        ["code"] = code,
        ["redirect_uri"] = RedirectUri,
        ["code_verifier"] = verifier ?? ""
    });

    var tokenRes = await http.SendAsync(tokenReq);
    if (!tokenRes.IsSuccessStatusCode) return Results.Unauthorized();
    using var tokenDoc = JsonDocument.Parse(await tokenRes.Content.ReadAsStringAsync());
    var accessToken = tokenDoc.RootElement.GetProperty("access_token").GetString()!;

    using var userReq = new HttpRequestMessage(HttpMethod.Get, $"{Issuer}/oauth/userinfo");
    userReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
    var userRes = await http.SendAsync(userReq);
    var profileJson = await userRes.Content.ReadAsStringAsync();

    ctx.Session.SetString("access_token", accessToken);
    ctx.Session.SetString("user", profileJson);
    return Results.Redirect("/dashboard");
});

app.Run();`}];var Cc=(e,t,s,r)=>t(s(),r()),Ic=S('<div class="code-block svelte-uobqmw"><div class="code-header svelte-uobqmw"><span class="code-lang svelte-uobqmw"> </span> <button type="button" class="copy-btn svelte-uobqmw"><span class="material-symbols-rounded" style="font-size: 16px;"> </span> <span> </span></button></div> <pre class="svelte-uobqmw"><code class="svelte-uobqmw"> </code></pre></div>'),Ac=S('<span class="material-symbols-rounded" style="font-size: 18px;">arrow_back</span> Developer Portal',1),Pc=(e,t)=>t(e.currentTarget.value),$c=S('<option class="svelte-uobqmw"> </option>'),Nc=(e,t,s)=>t(a(s).id),Oc=S('<button type="button"> </button>'),Dc=(e,t,s)=>t(a(s).id),Uc=S('<button type="button"><span class="material-symbols-rounded toc-icon svelte-uobqmw"> </span> <span> </span></button>'),jc=(e,t,s)=>t("base",s),Lc=e=>{e.preventDefault(),be.navigate("/developer")},zc=S('<div class="docs-page svelte-uobqmw"><header class="top-bar svelte-uobqmw"><div class="bar-left svelte-uobqmw"><!> <h1 class="wordmark svelte-uobqmw">Developer Docs</h1></div> <div class="bar-right svelte-uobqmw"><label class="lang-select-wrap svelte-uobqmw"><span class="material-symbols-rounded lang-select-icon svelte-uobqmw">code</span> <select class="lang-select svelte-uobqmw" aria-label="Code example language"></select> <span class="material-symbols-rounded lang-select-chevron svelte-uobqmw">expand_more</span></label> <!></div></header> <nav class="mobile-toc svelte-uobqmw" aria-label="Documentation sections"></nav> <div class="docs-layout svelte-uobqmw"><aside class="toc-sidebar svelte-uobqmw" aria-label="Table of contents"><div class="toc-inner svelte-uobqmw"><div class="toc-title svelte-uobqmw">On this page</div> <!></div></aside> <main class="docs-content svelte-uobqmw"><section id="overview" class="doc-section svelte-uobqmw"><h2 class="svelte-uobqmw">Endpoints</h2> <div class="base-url-box svelte-uobqmw"><span class="meta-label svelte-uobqmw">Base URL</span> <div class="inline-copy-row svelte-uobqmw"><code class="svelte-uobqmw"></code> <button type="button" class="copy-btn svelte-uobqmw"><span class="material-symbols-rounded" style="font-size: 16px;"> </span> <span> </span></button></div></div> <div class="table-wrap svelte-uobqmw"><table class="svelte-uobqmw"><thead><tr><th class="svelte-uobqmw">Purpose</th><th class="svelte-uobqmw">Method</th><th class="svelte-uobqmw">Path</th></tr></thead><tbody class="svelte-uobqmw"><tr class="svelte-uobqmw"><td class="svelte-uobqmw">OIDC Discovery</td><td class="svelte-uobqmw"><span class="method get svelte-uobqmw">GET</span></td><td class="svelte-uobqmw"><code class="svelte-uobqmw">/.well-known/openid-configuration</code></td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw">OAuth Server Metadata</td><td class="svelte-uobqmw"><span class="method get svelte-uobqmw">GET</span></td><td class="svelte-uobqmw"><code class="svelte-uobqmw">/.well-known/oauth-authorization-server</code></td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw">JWKS</td><td class="svelte-uobqmw"><span class="method get svelte-uobqmw">GET</span></td><td class="svelte-uobqmw"><code class="svelte-uobqmw">/oauth/jwks</code></td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw">Authorization</td><td class="svelte-uobqmw"><span class="method get svelte-uobqmw">GET</span></td><td class="svelte-uobqmw"><code class="svelte-uobqmw">/oauth/authorize</code></td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw">Token Exchange</td><td class="svelte-uobqmw"><span class="method post svelte-uobqmw">POST</span></td><td class="svelte-uobqmw"><code class="svelte-uobqmw">/oauth/token</code></td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw">UserInfo</td><td class="svelte-uobqmw"><span class="method get svelte-uobqmw">GET</span> <span class="method post svelte-uobqmw">POST</span></td><td class="svelte-uobqmw"><code class="svelte-uobqmw">/oauth/userinfo</code></td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw">Token Introspection</td><td class="svelte-uobqmw"><span class="method post svelte-uobqmw">POST</span></td><td class="svelte-uobqmw"><code class="svelte-uobqmw">/oauth/token/introspect</code></td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw">Token Revocation</td><td class="svelte-uobqmw"><span class="method post svelte-uobqmw">POST</span></td><td class="svelte-uobqmw"><code class="svelte-uobqmw">/oauth/token/revoke</code></td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw">Apps Launcher</td><td class="svelte-uobqmw"><span class="method get svelte-uobqmw">GET</span></td><td class="svelte-uobqmw"><code class="svelte-uobqmw">/oauth/launcher-apps</code></td></tr></tbody></table></div></section> <section id="creating-app" class="doc-section svelte-uobqmw"><h2 class="svelte-uobqmw">Developer Apps</h2> <p class="svelte-uobqmw">Create and manage OAuth clients in the <a href="/developer">Developer Portal</a>.</p> <div class="table-wrap svelte-uobqmw"><table class="svelte-uobqmw"><thead><tr><th class="svelte-uobqmw">Field</th><th class="svelte-uobqmw">Required</th><th class="svelte-uobqmw">Rules</th></tr></thead><tbody class="svelte-uobqmw"><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><strong class="svelte-uobqmw">Name</strong></td><td class="svelte-uobqmw">Yes</td><td class="svelte-uobqmw">Shown on the consent screen and Apps Launcher.</td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><strong class="svelte-uobqmw">Short Name</strong></td><td class="svelte-uobqmw">No</td><td class="svelte-uobqmw">Max 30 chars. Used as the Apps Launcher tile label.</td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><strong class="svelte-uobqmw">Redirect URIs</strong></td><td class="svelte-uobqmw">Yes</td><td class="svelte-uobqmw">Max 10 full URLs. Exact match required.</td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><strong class="svelte-uobqmw">Website URL</strong></td><td class="svelte-uobqmw">Launcher</td><td class="svelte-uobqmw">Host must match a registered Redirect URI host.</td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><strong class="svelte-uobqmw">Sign-in URL</strong></td><td class="svelte-uobqmw">Recommended</td><td class="svelte-uobqmw">Route that starts OAuth sign-in. Opened when clicking the app in the Apps Launcher.</td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><strong class="svelte-uobqmw">Icon</strong></td><td class="svelte-uobqmw">Launcher</td><td class="svelte-uobqmw">Square PNG under 2 MB, uploaded after creation.</td></tr></tbody></table></div></section> <section id="verification" class="doc-section svelte-uobqmw"><h2 class="svelte-uobqmw">Verification &amp; Featured Status</h2> <div class="two-col svelte-uobqmw"><div class="mini-card svelte-uobqmw"><h4 class="svelte-uobqmw">Verified <!></h4> <ul class="svelte-uobqmw"><li class="svelte-uobqmw">Verified badge on the consent screen.</li> <li class="svelte-uobqmw">Access to <code class="svelte-uobqmw">GET /oauth/launcher-apps</code>.</li> <li class="svelte-uobqmw">Appears in the Apps Launcher and eligible to be marked <strong>Featured</strong> by an admin.</li></ul></div> <div class="mini-card svelte-uobqmw"><h4 class="svelte-uobqmw">Apps Launcher Requirements</h4> <ul class="svelte-uobqmw"><li class="svelte-uobqmw">Verified by an admin.</li> <li class="svelte-uobqmw">Square PNG icon under 2 MB.</li> <li class="svelte-uobqmw">Website URL host matches a registered Redirect URI host.</li></ul></div></div></section> <section id="discovery" class="doc-section svelte-uobqmw"><h2 class="svelte-uobqmw">Discovery &amp; JWKS</h2> <h3 class="svelte-uobqmw"><code class="svelte-uobqmw">GET /.well-known/openid-configuration</code></h3> <p class="muted svelte-uobqmw">Alias: <code class="svelte-uobqmw">/.well-known/oauth-authorization-server</code></p> <!> <h3 class="svelte-uobqmw"><code class="svelte-uobqmw">GET /oauth/jwks</code></h3> <!></section> <section id="scopes" class="doc-section svelte-uobqmw"><h2 class="svelte-uobqmw">Scopes &amp; Claims</h2> <p class="svelte-uobqmw">Scopes are space-separated. <code class="svelte-uobqmw">sub</code> is always returned as a string user ID.</p> <div class="table-wrap svelte-uobqmw"><table class="svelte-uobqmw"><thead><tr><th class="svelte-uobqmw">Scope</th><th class="svelte-uobqmw">Claims</th></tr></thead><tbody class="svelte-uobqmw"><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><code class="svelte-uobqmw">openid</code></td><td class="svelte-uobqmw">RS256 <code class="svelte-uobqmw">id_token</code>, <code class="svelte-uobqmw">sub</code>, <code class="svelte-uobqmw">name</code>, <code class="svelte-uobqmw">email</code>, <code class="svelte-uobqmw">email_verified</code>, <code class="svelte-uobqmw">birthdate</code>, <code class="svelte-uobqmw">picture</code></td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><code class="svelte-uobqmw">name</code></td><td class="svelte-uobqmw"><code class="svelte-uobqmw">name</code></td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><code class="svelte-uobqmw">email</code></td><td class="svelte-uobqmw"><code class="svelte-uobqmw">email</code>, <code class="svelte-uobqmw">email_verified</code></td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><code class="svelte-uobqmw">dob</code></td><td class="svelte-uobqmw"><code class="svelte-uobqmw">birthdate</code> in <code class="svelte-uobqmw">YYYY-MM-DD</code></td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><code class="svelte-uobqmw">profile_picture</code></td><td class="svelte-uobqmw"><code class="svelte-uobqmw">picture</code> as a full HTTPS URL</td></tr></tbody></table></div></section> <section id="oauth-flow" class="doc-section svelte-uobqmw"><h2 class="svelte-uobqmw">OAuth 2.0 &amp; OIDC Flow</h2> <h3 class="svelte-uobqmw">1. State &amp; PKCE</h3> <p class="svelte-uobqmw"><code class="svelte-uobqmw">state</code> is required, min 8 chars. PKCE supports <code class="svelte-uobqmw">S256</code> only with a 43 to 128 char <code class="svelte-uobqmw">code_verifier</code>.</p> <!> <h3 class="svelte-uobqmw">2. Authorize: <code class="svelte-uobqmw">GET /oauth/authorize</code></h3> <div class="table-wrap svelte-uobqmw"><table class="svelte-uobqmw"><thead><tr><th class="svelte-uobqmw">Param</th><th class="svelte-uobqmw">Required</th><th class="svelte-uobqmw">Value</th></tr></thead><tbody class="svelte-uobqmw"><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><code class="svelte-uobqmw">client_id</code></td><td class="svelte-uobqmw">Yes</td><td class="svelte-uobqmw">App Client ID</td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><code class="svelte-uobqmw">redirect_uri</code></td><td class="svelte-uobqmw">Yes</td><td class="svelte-uobqmw">Exact match to a registered Redirect URI</td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><code class="svelte-uobqmw">response_type</code></td><td class="svelte-uobqmw">Yes</td><td class="svelte-uobqmw"><code class="svelte-uobqmw">code</code></td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><code class="svelte-uobqmw">scope</code></td><td class="svelte-uobqmw">Yes</td><td class="svelte-uobqmw">Space-separated scopes</td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><code class="svelte-uobqmw">state</code></td><td class="svelte-uobqmw">Yes</td><td class="svelte-uobqmw">Min 8 chars</td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><code class="svelte-uobqmw">code_challenge</code></td><td class="svelte-uobqmw">Recommended</td><td class="svelte-uobqmw">Base64URL SHA-256 of <code class="svelte-uobqmw">code_verifier</code>, 43 to 128 chars</td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><code class="svelte-uobqmw">code_challenge_method</code></td><td class="svelte-uobqmw">With PKCE</td><td class="svelte-uobqmw"><code class="svelte-uobqmw">S256</code></td></tr></tbody></table></div> <!> <p class="svelte-uobqmw">Authorization codes expire after 10 minutes and are single-use.</p> <h3 class="svelte-uobqmw">3. Token Exchange: <code class="svelte-uobqmw">POST /oauth/token</code></h3> <p class="svelte-uobqmw"><code class="svelte-uobqmw">application/x-www-form-urlencoded</code> with HTTP Basic Auth or <code class="svelte-uobqmw">client_id</code> / <code class="svelte-uobqmw">client_secret</code> in the form body. Access tokens expire after 1 hour.</p> <!> <!> <h3 class="svelte-uobqmw">4. Verify <code class="svelte-uobqmw">id_token</code></h3> <!> <h3 class="svelte-uobqmw">5. UserInfo: <code class="svelte-uobqmw">GET</code> / <code class="svelte-uobqmw">POST /oauth/userinfo</code></h3> <!> <!></section> <section id="tokens" class="doc-section svelte-uobqmw"><h2 class="svelte-uobqmw">Token Management</h2> <h3 class="svelte-uobqmw">Introspection: <code class="svelte-uobqmw">POST /oauth/token/introspect</code></h3> <p class="svelte-uobqmw">Requires client auth. Clients can only introspect tokens issued to them.</p> <!> <!> <h3 class="svelte-uobqmw">Revocation: <code class="svelte-uobqmw">POST /oauth/token/revoke</code></h3> <p class="svelte-uobqmw">Requires client auth. Returns HTTP <code class="svelte-uobqmw">200</code> with an empty body.</p> <!></section> <section id="apps-launcher" class="doc-section svelte-uobqmw"><h2 class="svelte-uobqmw">Apps Launcher API</h2> <p class="svelte-uobqmw"><code class="svelte-uobqmw">GET /oauth/launcher-apps</code>, alias <code class="svelte-uobqmw">/account/launcher-apps</code>. CORS enabled with credentials.</p> <div class="callout info svelte-uobqmw"><span class="material-symbols-rounded callout-icon svelte-uobqmw">verified</span> <div><div class="callout-title svelte-uobqmw">Verified Apps Only</div> <p style="margin-bottom: 0;" class="svelte-uobqmw">Authenticate with <code class="svelte-uobqmw">Authorization: Bearer &lt;access_token&gt;</code>.</p></div></div> <!> <!> <div class="table-wrap svelte-uobqmw"><table class="svelte-uobqmw"><thead><tr><th class="svelte-uobqmw">Field</th><th class="svelte-uobqmw">Details</th></tr></thead><tbody class="svelte-uobqmw"><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><code class="svelte-uobqmw">linked</code></td><td class="svelte-uobqmw">Eligible apps authorized by the user. Always starts with <code class="svelte-uobqmw">JoshAtticusID</code>.</td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><code class="svelte-uobqmw">featured</code></td><td class="svelte-uobqmw">Eligible admin-featured apps not already in <code class="svelte-uobqmw">linked</code>.</td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><code class="svelte-uobqmw">short_name</code></td><td class="svelte-uobqmw">Tile label; fall back to <code class="svelte-uobqmw">name</code> when null.</td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><code class="svelte-uobqmw">url</code></td><td class="svelte-uobqmw"><code class="svelte-uobqmw">signin_url || website</code>.</td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><code class="svelte-uobqmw">last_used</code>, <code class="svelte-uobqmw">created_at</code></td><td class="svelte-uobqmw">ISO 8601 timestamps or null.</td></tr></tbody></table></div></section> <section id="full-example" class="doc-section svelte-uobqmw"><h2 class="svelte-uobqmw">Full Example</h2> <!></section> <section id="errors" class="doc-section svelte-uobqmw"><h2 class="svelte-uobqmw">Error Codes</h2> <div class="table-wrap svelte-uobqmw"><table class="svelte-uobqmw"><thead><tr><th class="svelte-uobqmw">Error</th><th class="svelte-uobqmw">HTTP</th><th class="svelte-uobqmw">Cause</th></tr></thead><tbody class="svelte-uobqmw"><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><code class="svelte-uobqmw">invalid_request</code></td><td class="svelte-uobqmw">400</td><td class="svelte-uobqmw">Missing or short <code class="svelte-uobqmw">state</code>, invalid PKCE, or missing params.</td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><code class="svelte-uobqmw">invalid_client</code></td><td class="svelte-uobqmw">400 / 401</td><td class="svelte-uobqmw">Unknown <code class="svelte-uobqmw">client_id</code> or invalid <code class="svelte-uobqmw">client_secret</code>.</td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><code class="svelte-uobqmw">unauthorized_client</code></td><td class="svelte-uobqmw">400 / 403</td><td class="svelte-uobqmw">Application is banned.</td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><code class="svelte-uobqmw">invalid_redirect_uri</code></td><td class="svelte-uobqmw">400</td><td class="svelte-uobqmw"><code class="svelte-uobqmw">redirect_uri</code> does not match a registered URI.</td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><code class="svelte-uobqmw">invalid_scope</code></td><td class="svelte-uobqmw">400</td><td class="svelte-uobqmw">Unsupported scope requested.</td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><code class="svelte-uobqmw">invalid_grant</code></td><td class="svelte-uobqmw">400</td><td class="svelte-uobqmw">PKCE <code class="svelte-uobqmw">code_verifier</code> mismatch.</td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><code class="svelte-uobqmw">invalid_token</code></td><td class="svelte-uobqmw">401</td><td class="svelte-uobqmw">Missing, revoked, or expired access token.</td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><code class="svelte-uobqmw">access_denied</code></td><td class="svelte-uobqmw">403</td><td class="svelte-uobqmw">User denied consent or legacy sign-in disabled on account.</td></tr><tr class="svelte-uobqmw"><td class="svelte-uobqmw"><code class="svelte-uobqmw">unverified_client</code></td><td class="svelte-uobqmw">403</td><td class="svelte-uobqmw">Unverified app called <code class="svelte-uobqmw">/oauth/launcher-apps</code>.</td></tr></tbody></table></div></section></main></div></div>');function Bc(e,t){Pt(t,!0);const s=(H,ce=ca,Y=ca,$e=ca)=>{var _e=Ic(),De=c(_e),Be=c(De),Ge=c(Be),it=n(Be,2);it.__click=[Cc,l,ce,$e];var dt=c(it),qt=c(dt),rt=n(dt,2),Bt=c(rt),Nt=n(De,2),Vt=c(Nt),Tt=c(Vt);Z(()=>{D(Ge,Y()),D(qt,a(m)===ce()?"check":"content_copy"),D(Bt,a(m)===ce()?"Copied":"Copy"),D(Tt,$e())}),f(H,_e)},r="https://id.joshattic.us",u="joshatticus_docs_lang",i=[{id:"overview",label:"Endpoints",icon:"menu_book"},{id:"creating-app",label:"Developer Apps",icon:"add_box"},{id:"verification",label:"Verification & Featured",icon:"verified"},{id:"discovery",label:"Discovery & JWKS",icon:"public"},{id:"scopes",label:"Scopes & Claims",icon:"badge"},{id:"oauth-flow",label:"OAuth 2.0 & OIDC Flow",icon:"lock"},{id:"tokens",label:"Token Management",icon:"key"},{id:"apps-launcher",label:"Apps Launcher API",icon:"apps"},{id:"full-example",label:"Full Example",icon:"code"},{id:"errors",label:"Error Codes",icon:"shield"}];let h=x("node"),g=x("overview"),k=x(!1),m=x(null),b=null;function w(H){o(h,H,!0);try{localStorage.setItem(u,H)}catch{}}function l(H,ce){var Y;(Y=navigator.clipboard)==null||Y.writeText(ce).then(()=>{o(m,H,!0),b&&clearTimeout(b),b=setTimeout(()=>{a(m)===H&&o(m,null)},1800)})}function v(H){o(g,H,!0);const ce=document.getElementById(H);ce&&(ce.scrollIntoView({behavior:"smooth",block:"start"}),window.history.replaceState({},"",`/developer/docs#${H}`))}const d={discoveryResponse:`{
  "issuer": "https://id.joshattic.us",
  "authorization_endpoint": "https://id.joshattic.us/oauth/authorize",
  "token_endpoint": "https://id.joshattic.us/oauth/token",
  "userinfo_endpoint": "https://id.joshattic.us/oauth/userinfo",
  "jwks_uri": "https://id.joshattic.us/oauth/jwks",
  "revocation_endpoint": "https://id.joshattic.us/oauth/token/revoke",
  "introspection_endpoint": "https://id.joshattic.us/oauth/token/introspect",
  "response_types_supported": ["code"],
  "grant_types_supported": ["authorization_code"],
  "subject_types_supported": ["public"],
  "id_token_signing_alg_values_supported": ["RS256"],
  "scopes_supported": ["name", "dob", "email", "profile_picture", "openid"],
  "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
  "claims_supported": ["sub", "name", "email", "email_verified", "picture", "birthdate"],
  "code_challenge_methods_supported": ["S256"]
}`,jwksResponse:`{
  "keys": [
    {
      "kty": "RSA",
      "alg": "RS256",
      "use": "sig",
      "kid": "...",
      "n": "...",
      "e": "AQAB"
    }
  ]
}`,authorizeUrl:`https://id.joshattic.us/oauth/authorize
  ?client_id=YOUR_CLIENT_ID
  &redirect_uri=https%3A%2F%2Fyourapp.example%2Fauth%2Fcallback
  &response_type=code
  &scope=openid%20email%20name
  &state=GENERATED_STATE
  &code_challenge=GENERATED_S256_CHALLENGE
  &code_challenge_method=S256`,tokenCurl:`curl -X POST https://id.joshattic.us/oauth/token \\
  -u "YOUR_CLIENT_ID:YOUR_CLIENT_SECRET" \\
  -H "Content-Type: application/x-www-form-urlencoded" \\
  -d "grant_type=authorization_code" \\
  -d "code=AUTHORIZATION_CODE" \\
  -d "redirect_uri=https://yourapp.example/auth/callback" \\
  -d "code_verifier=STORED_CODE_VERIFIER"`,tokenResponse:`{
  "access_token": "...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "scope": "openid email name",
  "id_token": "eyJhbGciOiJSUzI1NiIsImtpZCI6Ii4uLiJ9..."
}`,userinfoCurl:`curl https://id.joshattic.us/oauth/userinfo \\
  -H "Authorization: Bearer ACCESS_TOKEN"`,userinfoResponse:`{
  "sub": "42",
  "name": "Josh",
  "email": "josh@joshattic.us",
  "email_verified": true,
  "birthdate": "2011-02-09",
  "picture": "https://id.joshattic.us/static/uploads/..."
}`,introspectCurl:`curl -X POST https://id.joshattic.us/oauth/token/introspect \\
  -u "YOUR_CLIENT_ID:YOUR_CLIENT_SECRET" \\
  -H "Content-Type: application/x-www-form-urlencoded" \\
  -d "token=ACCESS_TOKEN"`,introspectResponse:`// Active
{
  "active": true,
  "scope": "openid email name",
  "client_id": "YOUR_CLIENT_ID",
  "username": "josh@joshattic.us",
  "token_type": "Bearer",
  "sub": "42"
}

// Inactive
{
  "active": false
}`,revokeCurl:`curl -X POST https://id.joshattic.us/oauth/token/revoke \\
  -u "YOUR_CLIENT_ID:YOUR_CLIENT_SECRET" \\
  -H "Content-Type: application/x-www-form-urlencoded" \\
  -d "token=ACCESS_TOKEN" \\
  -d "token_type_hint=access_token"`,launcherResponse:`{
  "linked": [
    {
      "id": "joshatticus-id",
      "name": "JoshAtticusID",
      "short_name": "ID",
      "icon": "https://id.joshattic.us/static/joshatticusid.png",
      "url": "https://id.joshattic.us/dashboard",
      "website": "https://id.joshattic.us",
      "signin_url": "https://id.joshattic.us/dashboard",
      "verified": true,
      "featured": false,
      "last_used": null,
      "created_at": null
    },
    {
      "id": "a1b2c3d4",
      "name": "Example App",
      "short_name": "Example",
      "icon": "https://id.joshattic.us/static/uploads/app_icon_....png",
      "url": "https://yourapp.example/auth/joshatticus",
      "website": "https://yourapp.example",
      "signin_url": "https://yourapp.example/auth/joshatticus",
      "verified": true,
      "featured": true,
      "last_used": "2026-12-17T03:14:00+00:00",
      "created_at": "2026-11-01T12:00:00+00:00"
    }
  ],
  "featured": [
    {
      "id": "e5f6g7h8",
      "name": "Another Verified App",
      "short_name": "Another",
      "icon": "https://id.joshattic.us/static/uploads/app_icon_....png",
      "url": "https://another.example/auth/joshatticus",
      "website": "https://another.example",
      "signin_url": "https://another.example/auth/joshatticus",
      "verified": true,
      "featured": true,
      "last_used": null,
      "created_at": null
    }
  ]
}`};let p=ht(()=>cs.find(H=>H.id===a(h))||cs[0]);ma(()=>{document.title="Developer Documentation - JoshAtticusID",o(k,!!fa());try{const Y=localStorage.getItem(u);Y&&cs.some($e=>$e.id===Y)&&o(h,Y,!0)}catch{}const H=window.location.hash.replace(/^#/,"");H&&i.some(Y=>Y.id===H)&&(o(g,H,!0),requestAnimationFrame(()=>{var Y;(Y=document.getElementById(H))==null||Y.scrollIntoView({behavior:"instant",block:"start"})}));const ce=new IntersectionObserver(Y=>{for(const $e of Y)if($e.isIntersecting){o(g,$e.target.id,!0);break}},{rootMargin:"-96px 0px -65% 0px",threshold:0});for(const Y of i){const $e=document.getElementById(Y.id);$e&&ce.observe($e)}return()=>ce.disconnect()});var _=zc(),A=c(_),T=c(A),y=c(T);te(y,{variant:"tonal",onclick:()=>be.navigate("/developer"),children:(H,ce)=>{var Y=Ac();f(H,Y)},$$slots:{default:!0}});var q=n(T,2),I=c(q),se=n(c(I),2);Zr(se,()=>a(h));var E;se.__change=[Pc,w],wt(se,21,()=>cs,gt,(H,ce)=>{var Y=$c(),$e={},_e=c(Y);Z(()=>{$e!==($e=a(ce).id)&&(Y.value=(Y.__value=a(ce).id)==null?"":a(ce).id),D(_e,a(ce).label)}),f(H,Y)});var J=n(I,2);{var le=H=>{Za(H,{})},re=H=>{te(H,{onclick:()=>be.navigate("/"),children:(ce,Y)=>{var $e=ne("Sign in");f(ce,$e)},$$slots:{default:!0}})};$(J,H=>{a(k)?H(le):H(re,!1)})}var G=n(A,2);wt(G,21,()=>i,gt,(H,ce)=>{var Y=Oc();let $e;Y.__click=[Nc,v,ce];var _e=c(Y);Z(De=>{$e=Ve(Y,1,"mobile-toc-pill svelte-uobqmw",null,$e,De),D(_e,a(ce).label)},[()=>({active:a(g)===a(ce).id})]),f(H,Y)});var Se=n(G,2),L=c(Se),Q=c(L),ae=n(c(Q),2);wt(ae,17,()=>i,gt,(H,ce)=>{var Y=Uc();let $e;Y.__click=[Dc,v,ce];var _e=c(Y),De=c(_e),Be=n(_e,2),Ge=c(Be);Z(it=>{$e=Ve(Y,1,"toc-link svelte-uobqmw",null,$e,it),D(De,a(ce).icon),D(Ge,a(ce).label)},[()=>({active:a(g)===a(ce).id})]),f(H,Y)});var de=n(L,2),we=c(de),Ce=n(c(we),2),Oe=n(c(Ce),2),je=c(Oe);je.textContent=r;var ge=n(je,2);ge.__click=[jc,l,r];var Ae=c(ge),Pe=c(Ae),Fe=n(Ae,2),Ee=c(Fe),j=n(we,2),z=n(c(j),2),oe=n(c(z));oe.__click=[Lc];var Ie=n(j,2),xe=n(c(Ie),2),Ne=c(xe),K=c(Ne),P=n(c(K));is(P);var V=n(Ie,2),M=n(c(V),6);s(M,()=>"discovery",()=>"JSON",()=>d.discoveryResponse);var N=n(M,4);s(N,()=>"jwks",()=>"JSON",()=>d.jwksResponse);var R=n(V,4),O=n(c(R),6);s(O,()=>`pkce-${a(h)}`,()=>a(p).label,()=>a(p).pkce);var X=n(O,6);s(X,()=>"auth-url",()=>"Redirect URL",()=>d.authorizeUrl);var ee=n(X,8);s(ee,()=>"token-curl",()=>"cURL",()=>d.tokenCurl);var fe=n(ee,2);s(fe,()=>"token-resp",()=>"JSON Response",()=>d.tokenResponse);var Re=n(fe,4);s(Re,()=>`id-token-${a(h)}`,()=>a(p).label,()=>a(p).idTokenVerify);var pe=n(Re,4);s(pe,()=>"userinfo-curl",()=>"cURL",()=>d.userinfoCurl);var ye=n(pe,2);s(ye,()=>"userinfo-resp",()=>"JSON Response",()=>d.userinfoResponse);var qe=n(R,2),ie=n(c(qe),6);s(ie,()=>"introspect-curl",()=>"cURL",()=>d.introspectCurl);var U=n(ie,2);s(U,()=>"introspect-resp",()=>"JSON Response",()=>d.introspectResponse);var B=n(U,6);s(B,()=>"revoke-curl",()=>"cURL",()=>d.revokeCurl);var ve=n(qe,2),F=n(c(ve),6);s(F,()=>`launcher-${a(h)}`,()=>a(p).label,()=>a(p).launcher);var Te=n(F,2);s(Te,()=>"launcher-resp",()=>"JSON Response",()=>d.launcherResponse);var W=n(ve,2),C=n(c(W),2);s(C,()=>`full-${a(h)}`,()=>a(p).framework,()=>a(p).full),Z(()=>{E!==(E=a(h))&&(se.value=(se.__value=a(h))==null?"":a(h),ys(se,a(h))),D(Pe,a(m)==="base"?"check":"content_copy"),D(Ee,a(m)==="base"?"Copied":"Copy")}),f(e,_),$t()}aa(["click","change"]);var Mc=S('<span class="material-symbols-rounded" style="font-size: 18px;">arrow_back</span> Dashboard',1),Hc=S('<div class="center-loading svelte-1p2u1t"><!></div>'),Jc=S('<span class="featured-chip svelte-1p2u1t">FEATURED</span>'),Vc=S('<span class="ban-chip svelte-1p2u1t">BANNED</span>'),Fc=S('<div class="card app-row svelte-1p2u1t"><div class="app-info"><div class="app-title svelte-1p2u1t"><strong> </strong> <!> <!> <!></div> <div class="muted small svelte-1p2u1t"> </div> <div class="muted small svelte-1p2u1t">Client ID: <code> </code></div></div> <div class="btn-row svelte-1p2u1t"><!> <!> <!></div></div>'),Gc=S('<div class="pagination svelte-1p2u1t"><!> <span class="muted svelte-1p2u1t"> </span> <!></div>'),Wc=S('<div class="apps-list svelte-1p2u1t"></div> <!>',1),Yc=S("<!> <!>",1),Kc=S('<p>Provide a reason to send to the application owner:</p> <textarea rows="3" placeholder="Reason..." class="svelte-1p2u1t"></textarea>',1),Qc=S("<p> </p>"),Xc=S('<div class="page-wrap svelte-1p2u1t"><header class="top-bar svelte-1p2u1t"><div class="bar-left svelte-1p2u1t"><!> <h1 class="wordmark svelte-1p2u1t">Admin Panel</h1></div> <div class="bar-right svelte-1p2u1t"><span class="pill-count svelte-1p2u1t"> </span> <!></div></header> <section class="card legal-card svelte-1p2u1t"><div><h3 class="svelte-1p2u1t">Send Legal Update Notifications</h3> <p class="muted svelte-1p2u1t">Email all users and require re-acknowledgement on next sign-in.</p></div> <div class="btn-row svelte-1p2u1t"><!> <!> <!></div></section> <!></div> <!> <!>',1);function Zc(e,t){Pt(t,!0);let s=x(!0),r=x(at([])),u=x(1),i=x(1),h=x(0),g=x(!1),k=x("ban"),m=x(null),b=x(""),w=x(!1),l=x(""),v=x("");function d(j,z){o(l,j,!0),o(v,z,!0),o(w,!0)}async function p(j=1){o(s,!0);try{const z=await Je(`/admin/apps?page=${j}&per_page=10`);if(z.status===401||z.status===403){be.navigate("/dashboard",{replace:!0});return}if(z.ok){const oe=await z.json();o(r,oe.apps||[],!0),o(u,oe.page||1,!0),o(i,oe.pages||1,!0),o(h,oe.total||0,!0)}}finally{o(s,!1)}}async function _(j){(await Je(`/admin/apps/${j.id}/verify`,{method:"POST"})).ok&&await p(a(u))}async function A(j){const z=j.featured?"unfeature":"feature";(await Je(`/admin/apps/${j.id}/${z}`,{method:"POST"})).ok&&await p(a(u))}async function T(j){(await Je(`/admin/apps/${j.id}/unban`,{method:"POST"})).ok&&await p(a(u))}function y(j,z){o(k,j,!0),o(m,z,!0),o(b,""),o(g,!0)}async function q(){if(!a(m))return;const j=await Je(`/admin/apps/${a(m).id}/${a(k)}`,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({reason:a(b).trim()||"No reason provided"})});o(g,!1),j.ok&&await p(a(u))}async function I(j){const oe=await(await Je("/admin/send-legal-updates",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({type:j})})).json().catch(()=>({}));d("Legal Updates",oe.message||"Request completed.")}ma(async()=>{if(document.title="Admin Panel - JoshAtticusID",!fa()){be.navigate("/?reason=invalid_token",{replace:!0});return}const j=await Je("/account/is-admin");if(!j.ok||!(await j.json()).is_admin){be.navigate("/dashboard",{replace:!0});return}await p(1)});var se=Xc(),E=me(se),J=c(E),le=c(J),re=c(le);te(re,{variant:"tonal",onclick:()=>be.navigate("/dashboard"),children:(j,z)=>{var oe=Mc();f(j,oe)},$$slots:{default:!0}});var G=n(le,2),Se=c(G),L=c(Se),Q=n(Se,2);Za(Q,{});var ae=n(J,2),de=n(c(ae),2),we=c(de);te(we,{variant:"tonal",onclick:()=>I("terms"),children:(j,z)=>{var oe=ne("Terms");f(j,oe)},$$slots:{default:!0}});var Ce=n(we,2);te(Ce,{variant:"tonal",onclick:()=>I("privacy"),children:(j,z)=>{var oe=ne("Privacy");f(j,oe)},$$slots:{default:!0}});var Oe=n(Ce,2);te(Oe,{onclick:()=>I("both"),children:(j,z)=>{var oe=ne("Both");f(j,oe)},$$slots:{default:!0}});var je=n(ae,2);{var ge=j=>{var z=Hc(),oe=c(z);Xs(oe,{size:36}),f(j,z)},Ae=j=>{var z=Wc(),oe=me(z);wt(oe,21,()=>a(r),gt,(Ne,K)=>{var P=Fc(),V=c(P),M=c(V),N=c(M),R=c(N),O=n(N,2);{var X=_e=>{is(_e)};$(O,_e=>{a(K).verified&&_e(X)})}var ee=n(O,2);{var fe=_e=>{var De=Jc();f(_e,De)};$(ee,_e=>{a(K).featured&&_e(fe)})}var Re=n(ee,2);{var pe=_e=>{var De=Vc();f(_e,De)};$(Re,_e=>{a(K).banned&&_e(pe)})}var ye=n(M,2),qe=c(ye),ie=n(ye,2),U=n(c(ie)),B=c(U),ve=n(V,2),F=c(ve);const Te=ht(()=>a(K).featured?"outlined":"tonal");te(F,{get variant(){return a(Te)},onclick:()=>A(a(K)),children:(_e,De)=>{var Be=ne();Z(()=>D(Be,a(K).featured?"Unfeature":"Feature")),f(_e,Be)},$$slots:{default:!0}});var W=n(F,2);{var C=_e=>{te(_e,{variant:"outlined",onclick:()=>y("unverify",a(K)),children:(De,Be)=>{var Ge=ne("Unverify");f(De,Ge)},$$slots:{default:!0}})},H=_e=>{te(_e,{variant:"tonal",onclick:()=>_(a(K)),children:(De,Be)=>{var Ge=ne("Verify");f(De,Ge)},$$slots:{default:!0}})};$(W,_e=>{a(K).verified?_e(C):_e(H,!1)})}var ce=n(W,2);{var Y=_e=>{te(_e,{variant:"tonal",onclick:()=>T(a(K)),children:(De,Be)=>{var Ge=ne("Unban");f(De,Ge)},$$slots:{default:!0}})},$e=_e=>{te(_e,{variant:"danger",onclick:()=>y("ban",a(K)),children:(De,Be)=>{var Ge=ne("Ban");f(De,Ge)},$$slots:{default:!0}})};$(ce,_e=>{a(K).banned?_e(Y):_e($e,!1)})}Z(_e=>{D(R,a(K).name),D(qe,`Owner: ${a(K).owner_name??""} (${a(K).owner_email??""}) · Created ${_e??""}`),D(B,a(K).client_id)},[()=>Fa(a(K).created_at)]),f(Ne,P)});var Ie=n(oe,2);{var xe=Ne=>{var K=Gc(),P=c(K);const V=ht(()=>a(u)<=1);te(P,{variant:"tonal",get disabled(){return a(V)},onclick:()=>p(a(u)-1),children:(X,ee)=>{var fe=ne("Previous");f(X,fe)},$$slots:{default:!0}});var M=n(P,2),N=c(M),R=n(M,2);const O=ht(()=>a(u)>=a(i));te(R,{variant:"tonal",get disabled(){return a(O)},onclick:()=>p(a(u)+1),children:(X,ee)=>{var fe=ne("Next");f(X,fe)},$$slots:{default:!0}}),Z(()=>D(N,`Page ${a(u)??""} of ${a(i)??""}`)),f(Ne,K)};$(Ie,Ne=>{a(i)>1&&Ne(xe)})}f(j,z)};$(je,j=>{a(s)?j(ge):j(Ae,!1)})}var Pe=n(E,2);const Fe=ht(()=>{var j,z;return a(k)==="ban"?`Ban ${(j=a(m))==null?void 0:j.name}`:`Unverify ${(z=a(m))==null?void 0:z.name}`});va(Pe,{get open(){return a(g)},get title(){return a(Fe)},onclose:()=>o(g,!1),actions:z=>{var oe=Yc(),Ie=me(oe);te(Ie,{variant:"tonal",onclick:()=>o(g,!1),children:(Ne,K)=>{var P=ne("Cancel");f(Ne,P)},$$slots:{default:!0}});var xe=n(Ie,2);te(xe,{variant:"danger",onclick:q,children:(Ne,K)=>{var P=ne("Confirm");f(Ne,P)},$$slots:{default:!0}}),f(z,oe)},children:(z,oe)=>{var Ie=Kc(),xe=n(me(Ie),2);Qs(xe,()=>a(b),Ne=>o(b,Ne)),f(z,Ie)},$$slots:{actions:!0,default:!0}});var Ee=n(Pe,2);va(Ee,{get open(){return a(w)},get title(){return a(l)},onclose:()=>o(w,!1),actions:z=>{te(z,{onclick:()=>o(w,!1),children:(oe,Ie)=>{var xe=ne("OK");f(oe,xe)},$$slots:{default:!0}})},children:(z,oe)=>{var Ie=Qc(),xe=c(Ie);Z(()=>D(xe,a(v))),f(z,Ie)},$$slots:{actions:!0,default:!0}}),Z(()=>D(L,`${a(h)??""} total apps`)),f(e,se),$t()}var eu=S('<span class="material-symbols-rounded" style="font-size: 18px;">arrow_back</span> Go Back',1),tu=()=>be.navigate("/legal"),au=()=>be.navigate("/terms"),su=()=>be.navigate("/privacy"),ru=e=>{e.preventDefault(),be.navigate("/privacy")},ou=S(`<h2 class="svelte-gam291">7. Privacy Policy</h2> <p class="svelte-gam291">Our Privacy Policy describes how we collect, use, and share your personal information.
          You can view our Privacy Policy at <a href="/privacy">Privacy Policy</a>.</p>`,1),iu=S(`<h1 class="svelte-gam291">Terms of Service</h1> <p class="updated svelte-gam291">Last updated: March 8, 2026</p> <h2 class="svelte-gam291">1. Agreement to Terms</h2> <p class="svelte-gam291">By using our service, you agree to be bound by these Terms of Service.</p> <h2 class="svelte-gam291">2. Changes to Terms or Services</h2> <p class="svelte-gam291">We may modify the Terms at any time, in our sole discretion. If we do so, we'll let you
        know either by posting the modified Terms on the site or through other communications.</p> <h2 class="svelte-gam291">3. Who May Use the Services</h2> <p class="svelte-gam291">You may use the Services only if you are 13 years or older and are not barred from using
        the Services under applicable law.</p> <h2 class="svelte-gam291">4. Content on the Services</h2> <p class="svelte-gam291">You are responsible for your use of the Services and for any Content you provide,
        including compliance with applicable laws, rules, and regulations.</p> <h2 class="svelte-gam291">5. Termination</h2> <p class="svelte-gam291">We may terminate or suspend your access to and use of the Services, at our sole
        discretion, at any time and without notice to you.</p> <h2 class="svelte-gam291">6. Contact Us</h2> <p class="svelte-gam291">If you have any questions about these Terms, please contact us at <a href="mailto:id@joshattic.us">id@joshattic.us</a>.</p> <!>`,1),nu=S('<hr class="divider svelte-gam291">'),lu=S(`<h1 class="svelte-gam291">Privacy Policy</h1> <p class="updated svelte-gam291">Last updated: Dec 12, 2026</p> <h2 class="svelte-gam291">1. Introduction</h2> <p class="svelte-gam291">Welcome to our Privacy Policy. Your privacy is important to us. This policy explains how
        we collect, use, disclose, and safeguard your information when you use our service.</p> <h2 class="svelte-gam291">2. Information We Collect</h2> <p class="svelte-gam291">We may collect personal information from you such as your name, email address, and date of
        birth when you register for an account. Umami Analytics is also used to collect
        statistical information about your use of the service.</p> <h2 class="svelte-gam291">3. How We Use Your Information</h2> <p class="svelte-gam291">We use the information we collect to:</p> <ul class="svelte-gam291"><li>Create and manage your account.</li> <li>Provide and improve our services.</li> <li>Communicate with you.</li></ul> <p class="svelte-gam291">Please note that any uploaded content is visible to us and may be removed and/or reported
        to law enforcement should it contain offensive and/or illegal content.</p> <h2 class="svelte-gam291">4. Sharing Your Information</h2> <p class="svelte-gam291">We do not sell, trade, or otherwise transfer to outside parties your Personally
        Identifiable Information unless we provide users with advance notice. This does not
        include website hosting partners and other parties who assist us in operating our website,
        conducting our business, or serving our users, so long as those parties agree to keep
        this information confidential.</p> <h2 class="svelte-gam291">5. Security of Your Information</h2> <p class="svelte-gam291">We use administrative, technical, and physical security measures to help protect your
        personal information.</p> <h2 class="svelte-gam291">6. Contact Us</h2> <p class="svelte-gam291">If you have any questions about this Privacy Policy, please contact us at <a href="mailto:id@joshattic.us">id@joshattic.us</a>.</p>`,1),cu=S('<div class="bottom-actions svelte-gam291"><!> <!></div>'),uu=S('<div class="legal-wrap svelte-gam291"><div class="legal-card svelte-gam291"><div class="top-row svelte-gam291"><!> <div class="tabs svelte-gam291"><button>All Legal</button> <button>Terms</button> <button>Privacy</button></div></div> <!> <!> <!> <!></div></div>');function $s(e,t){Pt(t,!0);let s=x(!1);Lr(()=>{const E={legal:"Legal - JoshAtticusID",privacy:"Privacy Policy - JoshAtticusID",terms:"Terms of Service - JoshAtticusID"};document.title=E[t.section]}),ma(()=>{window.scrollTo({top:0})});async function r(){if(!fa()){be.navigate("/");return}o(s,!0);try{(await Je("/account/accept-legal",{method:"POST"})).ok&&be.navigate("/dashboard")}finally{o(s,!1)}}var u=uu(),i=c(u),h=c(i),g=c(h);te(g,{variant:"tonal",onclick:()=>window.history.back(),children:(E,J)=>{var le=eu();f(E,le)},$$slots:{default:!0}});var k=n(g,2),m=c(k);m.__click=[tu];let b;var w=n(m,2);w.__click=[au];let l;var v=n(w,2);v.__click=[su];let d;var p=n(h,2);{var _=E=>{var J=iu(),le=n(me(J),28);{var re=G=>{var Se=ou(),L=n(me(Se),2),Q=n(c(L));Q.__click=[ru],f(G,Se)};$(le,G=>{t.section==="terms"&&G(re)})}f(E,J)};$(p,E=>{(t.section==="terms"||t.section==="legal")&&E(_)})}var A=n(p,2);{var T=E=>{var J=nu();f(E,J)};$(A,E=>{t.section==="legal"&&E(T)})}var y=n(A,2);{var q=E=>{var J=lu();f(E,J)};$(y,E=>{(t.section==="privacy"||t.section==="legal")&&E(q)})}var I=n(y,2);{var se=E=>{var J=cu(),le=c(J);te(le,{variant:"tonal",onclick:()=>window.history.back(),children:(G,Se)=>{var L=ne("Go Back");f(G,L)},$$slots:{default:!0}});var re=n(le,2);te(re,{get loading(){return a(s)},onclick:r,children:(G,Se)=>{var L=ne("I have read and agree");f(G,L)},$$slots:{default:!0}}),f(E,J)};$(I,E=>{t.section==="legal"&&E(se)})}Z((E,J,le)=>{b=Ve(m,1,"svelte-gam291",null,b,E),l=Ve(w,1,"svelte-gam291",null,l,J),d=Ve(v,1,"svelte-gam291",null,d,le)},[()=>({active:t.section==="legal"}),()=>({active:t.section==="terms"}),()=>({active:t.section==="privacy"})]),f(e,u),$t()}aa(["click"]);function du(e,t){Pt(t,!0);let s=ht(()=>be.pathname.replace(/\/+$/,"")||"/");var r=Na(),u=me(r);{var i=g=>{br(g,{})},h=(g,k)=>{{var m=w=>{mn(w,{})},b=(w,l)=>{{var v=p=>{Tn(p,{})},d=(p,_)=>{{var A=y=>{tc(y,{})},T=(y,q)=>{{var I=E=>{Rc(E,{})},se=(E,J)=>{{var le=G=>{Bc(G,{})},re=(G,Se)=>{{var L=ae=>{Zc(ae,{})},Q=(ae,de)=>{{var we=Oe=>{$s(Oe,{section:"legal"})},Ce=(Oe,je)=>{{var ge=Pe=>{$s(Pe,{section:"privacy"})},Ae=(Pe,Fe)=>{{var Ee=z=>{$s(z,{section:"terms"})},j=z=>{br(z,{})};$(Pe,z=>{a(s)==="/terms"?z(Ee):z(j,!1)},Fe)}};$(Oe,Pe=>{a(s)==="/privacy"?Pe(ge):Pe(Ae,!1)},je)}};$(ae,Oe=>{a(s)==="/legal"?Oe(we):Oe(Ce,!1)},de)}};$(G,ae=>{a(s)==="/admin"?ae(L):ae(Q,!1)},Se)}};$(E,G=>{a(s)==="/developer/docs"?G(le):G(re,!1)},J)}};$(y,E=>{a(s)==="/developer"?E(I):E(se,!1)},q)}};$(p,y=>{a(s)==="/dashboard"?y(A):y(T,!1)},_)}};$(w,p=>{a(s)==="/authorize"||a(s)==="/oauth/authorize"?p(v):p(d,!1)},l)}};$(g,w=>{a(s)==="/signup"?w(m):w(b,!1)},k)}};$(u,g=>{a(s)==="/"?g(i):g(h,!1)})}f(e,r),$t()}const yr=document.getElementById("app");yr&&vi(du,{target:yr});
