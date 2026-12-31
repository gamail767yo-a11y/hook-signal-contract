/* Deterministic DOM test of own local JS, not a visual browser claim. */
"use strict";
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const m=JSON.parse(fs.readFileSync(process.argv[2],'utf8')),js=fs.readFileSync(process.argv[3],'utf8');
let active=null, mobile=true;
class Node{constructor(tag){this.tag=tag;this.children=[];this._text='';this.attrs={};this.callbacks={};this.className='';this.dataset={};}
 set textContent(t){this._text=String(t);this.children=[]}get textContent(){return this._text+this.children.map(n=>n.textContent).join(' ')}
 append(...n){this.children.push(...n)}replaceChildren(...n){this._text='';this.children=n}setAttribute(k,v){this.attrs[k]=String(v)}
 addEventListener(k,fn){this.callbacks[k]=fn}click(){if(this.callbacks.click)this.callbacks.click()}focus(){active=this}scrollIntoView(){}
}
const ids={};for(const id of ['signal-model','verdict','verdict-word','verdict-desc','summary-rows','route-detail','receipt-detail','scope-detail','stage-list','stage-count','filter-note','stage-detail'])ids[id]=new Node('div');
ids['signal-model'].textContent=JSON.stringify(m);
const filters=['all','attention','delivery'].map(value=>{let n=new Node('button');n.dataset.filter=value;return n});
const document={getElementById:id=>ids[id],createElement:t=>new Node(t),querySelectorAll:s=>{assert.equal(s,'[data-filter]');return filters}};
vm.runInNewContext(js,{document,window:{matchMedia:()=>({matches:mobile})}});
const names={OBSERVED_SYNTHETIC:'Observed synthetic',PREDICTED_ONLY:'Predicted only',NOT_ROUTED:'Not routed',HOLD:'Hold',PENDING:'Pending'};
assert.equal(ids['verdict-word'].textContent,names[m.status]);assert.equal(ids['stage-count'].textContent,'6 / 6 shown');
assert.equal(ids['stage-list'].children.length,6);assert.match(ids['stage-detail'].textContent,/Observed host receipt/);
assert.equal(ids['stage-list'].children[4].attrs['aria-pressed'],'true');
for(let i=0;i<6;i++){const s=m.stages[i];assert(ids['stage-list'].children[i].textContent.includes(s.label));assert(ids['stage-list'].children[i].textContent.includes(s.status))}
ids['stage-list'].children[5].click();assert(active===ids['stage-detail']);assert.match(ids['stage-detail'].textContent,/Model comprehension.*Unknown/);
ids['stage-detail'].children[0].click();assert(active===ids['stage-list'].children[5]);
filters[2].click();assert.equal(ids['stage-count'].textContent,'2 / 6 shown');assert.match(ids['filter-note'].textContent,/outside the filter/);assert.equal(filters[2].attrs['aria-pressed'],'true');ids['stage-detail'].children[0].click();assert(active===filters[2]);
ids['stage-list'].children[0].click();assert.match(ids['stage-detail'].textContent,/Predicted routing/);assert(active===ids['stage-detail']);
filters[1].click();assert.equal(ids['stage-count'].textContent,m.stages.filter(s=>s.attention).length+' / 6 shown');
filters[0].click();mobile=false;ids['stage-list'].children[0].click();assert(active===ids['stage-list'].children[0]);assert.match(ids['stage-detail'].textContent,/Registered/);
assert.match(ids['receipt-detail'].textContent,/Observed synthetic routes/);assert.match(ids['scope-detail'].textContent,/Declared profile/);assert.equal(ids['signal-model'].textContent,JSON.stringify(m));
console.log('DOM_FIXTURE_OK',m.status);
