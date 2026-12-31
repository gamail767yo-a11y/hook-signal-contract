"use strict";
(()=>{
 const m=JSON.parse(document.getElementById("signal-model").textContent),$=id=>document.getElementById(id);
 const el=(tag,cls,txt)=>{const n=document.createElement(tag);if(cls)n.className=cls;if(txt!==undefined)n.textContent=String(txt);return n};
 const button=(txt,cls)=>{const n=el("button",cls,txt);n.type="button";return n};
 const badge=(label,tone)=>el("span","badge "+tone,label);
 const overall={OBSERVED_SYNTHETIC:["Observed synthetic","good"],PREDICTED_ONLY:["Predicted only","warn"],NOT_ROUTED:["Not routed","unknown"],HOLD:["Hold","warn"],PENDING:["Pending","warn"]};
 const [label,tone]=overall[m.status];$("verdict").className="verdict "+tone;$("verdict-word").textContent=label;$("verdict-desc").textContent=m.reason_label;
 function rows(where,items){for(const [k,v] of items){const d=el("div","data-line");d.append(el("span","",k),el("strong","",v));where.append(d)}}
 rows($("summary-rows"),m.summary_rows);rows($("route-detail"),m.route_rows);rows($("receipt-detail"),m.receipt_rows);rows($("scope-detail"),m.scope_rows);
 const filters=[...document.querySelectorAll("[data-filter]")];let selected=m.stages.find(s=>s.id==="receipt")||m.stages[0],filter="all",rowMap=new Map();
 const matches=s=>filter==="all"||filter==="attention"&&s.attention||filter==="delivery"&&(s.id==="prediction"||s.id==="receipt");
 function choose(s){selected=s;drawRows();drawDetail();if(window.matchMedia("(max-width:990px)").matches){$("stage-detail").focus({preventScroll:true});$("stage-detail").scrollIntoView({block:"start",behavior:"auto"})}else{const b=rowMap.get(s.id);if(b)b.focus({preventScroll:true})}}
 function back(){const b=selected&&rowMap.get(selected.id)||filters.find(x=>x.dataset.filter===filter)||filters[0];if(b){b.focus({preventScroll:true});b.scrollIntoView({block:"nearest",behavior:"auto"})}}
 function drawRows(){
   const visible=m.stages.filter(matches);rowMap=new Map();$("stage-list").replaceChildren();
   $("stage-count").textContent=visible.length+" / "+m.stages.length+" shown";
   $("filter-note").textContent=selected&&!matches(selected)?"Selected stage is outside the filter; details remain pinned.":"";
   for(const s of visible){
    const b=button("","stage-row"),copy=el("div","");
    b.setAttribute("aria-pressed",String(s===selected));b.setAttribute("aria-controls","stage-detail");
    copy.append(el("strong","",s.label),el("small","",s.note));
    b.append(el("span","step-no",String(m.stages.indexOf(s)+1).padStart(2,"0")),copy,badge(s.status,s.tone));
    b.addEventListener("click",()=>choose(s));rowMap.set(s.id,b);$("stage-list").append(b)
   }
   if(!visible.length)$("stage-list").append(el("p","empty-note","No lifecycle stages match this view."))
 }
 function drawDetail(){
  const d=$("stage-detail");d.replaceChildren();
  if(!selected){d.append(el("p","empty-note","No stage selected."));return}
  const s=selected,b=button("← Back to stage ledger","back");b.addEventListener("click",back);d.append(b);
  const head=el("div","detail-title"),copy=el("div","");
  copy.append(el("p","eyebrow","Stage "+String(m.stages.indexOf(s)+1).padStart(2,"0")+" / Selected fixture"),el("h3","",s.label));head.append(copy,badge(s.status,s.tone));d.append(head);
  d.append(el("p","detail-callout "+s.tone,s.note));const details=el("div","detail-lines");rows(details,s.rows);d.append(details);
  d.append(el("p","detail-note","No live host observation, model comprehension, instruction execution or real action authority is established."));
 }
 for(const f of filters)f.addEventListener("click",()=>{filter=f.dataset.filter;for(const b of filters)b.setAttribute("aria-pressed",String(b===f));drawRows()});
 drawRows();drawDetail();
})();
