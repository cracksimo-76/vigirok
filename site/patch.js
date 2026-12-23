'use strict';
const $=id=>document.getElementById(id);
const CVE=/^CVE-\d{4}-\d{4,}$/i;
const allowedPriority=new Set(['P1','P2','NQ','P3']);
function selection(cards,filters){
    const q=filters.query.trim().toLowerCase();
    const seen=new Set();
    return cards.filter(c=>{
        if(!c||typeof c.cve!=='string'||!CVE.test(c.cve)||!allowedPriority.has(c.priority))return false;
        const id=c.cve.toUpperCase();
        if(seen.has(id))return false;
        seen.add(id);
        const e=c.evidence||{};
        const haystack=[c.cve,c.title,c.products,...(Array.isArray(c.tech)?c.tech:[])].join(' ').toLowerCase();
        return (filters.period==='all'||(filters.period==='day'?c.recent===true:c.week===true))&&
            (!filters.priority||c.priority===filters.priority)&&
            (!filters.evidence||(filters.evidence==='patch'?e.patch===true:!(e.versions===true&&e.measures===true)))&&
            (!q||haystack.includes(q));
    }).sort((a,b)=>['P1','P2','NQ','P3'].indexOf(a.priority)-['P1','P2','NQ','P3'].indexOf(b.priority));
}
function dataAge(collection,now=Date.now()){
    const t=Date.parse(collection);
    return Number.isFinite(t)&&t<=now+300000&&now-t<=10800000;
}
if(typeof module!=='undefined')module.exports={selection,dataAge};
if(typeof document!=='undefined'){
    let data=null,limit=30;
    const el=(tag,txt,cls)=>{const node=document.createElement(tag);if(txt!==undefined)node.textContent=String(txt);if(cls)node.className=cls;return node;};
    function render(){
        if(!data)return;
        const filters={query:$('patch-query').value,period:$('patch-period').value,priority:$('patch-priority').value,evidence:$('patch-evidence').value};
        const rows=selection(data.cards,filters);
        const kpis=$('patch-kpis');kpis.replaceChildren();
        for(const [n,label] of [[rows.length,'CVE à examiner'],[rows.filter(c=>c.evidence?.patch===true).length,'Références Patch présentes'],[rows.filter(c=>!(c.evidence?.versions===true&&c.evidence?.measures===true)).length,'Versions / mesures manquantes']]){
            const k=el('div',undefined,'kpi');k.append(el('b',n),el('small',label));kpis.append(k);
        }
        const fresh=dataAge(data.collection);
        const healthy=Number.isInteger(data.audit?.good)&&data.audit.good>0&&data.audit.good===data.audit.total;
        $('patch-status').textContent='Collecte : '+(Number.isFinite(Date.parse(data.collection))?new Date(data.collection).toLocaleString('fr-FR'):'non datée')+' · '+(!fresh?'Données anciennes ou invalides : ne pas engager de remédiation sur cette base.':!healthy?'Sources partiellement disponibles : qualification nécessaire.':'Sources déclarées opérationnelles ; vérifier les documents éditeurs.');
        $('patch-count').textContent=rows.length+' CVE publiques — aucun équipement identifié';
        const list=$('patch-results');list.replaceChildren();
        if(!rows.length)list.append(el('p','Aucun résultat dans ce périmètre. Cela ne signifie pas qu’aucune mise à jour n’est nécessaire.'));
        for(const c of rows.slice(0,limit)){
            const article=el('article',undefined,'patch-row'),info=el('div'),e=c.evidence||{};
            info.append(el('strong',c.priority+' · '+c.cve,c.priority==='P1'?'red':c.priority==='P2'?'amber':''),el('h3',c.title||c.cve),el('p','CVSS : '+(c.score??'N/D')+' · '+(c.kev?'KEV — exploitation connue':'Exploitation non confirmée par KEV')));
            const tags=el('div',undefined,'evidence-tags');
            for(const [label,ok] of [['Versions',e.versions===true],['Mesures',e.measures===true],['Référence Patch',e.patch===true]])tags.append(el('span',label+' : '+(ok?'présentes':'à qualifier'),ok?'found':'missing'));
            info.append(tags);
            const a=el('a','Voir la fiche CVE','button');a.href='./center.html?cve='+encodeURIComponent(c.cve)+'#cves';
            article.append(info,a);list.append(article);
        }
        $('patch-more').hidden=rows.length<=limit;
    }
    async function load(){
        $('patch-status').textContent='Chargement de la veille…';
        try{
            const r=await fetch('./center.json',{cache:'no-store'});
            if(!r.ok)throw Error('HTTP '+r.status);
            const v=await r.json();
            if(v.version!=='5.0'||v.release!=='RC3'||!Array.isArray(v.cards))throw Error('Format');
            data=v;render();
        }catch{
            data=null;
            for(const b of $('patch-kpis').querySelectorAll('b'))b.textContent='—';
            $('patch-results').replaceChildren();$('patch-count').textContent='';$('patch-more').hidden=true;
            $('patch-status').textContent='Données indisponibles. Aucun résultat antérieur ne sera présenté comme actuel.';
        }
    }
    for(const id of ['patch-query','patch-period','patch-priority','patch-evidence'])$(id).addEventListener(id==='patch-query'?'input':'change',()=>{limit=30;render()});
    $('patch-refresh').onclick=load;
    $('patch-reset').onclick=()=>{$('patch-query').value='';$('patch-period').value='week';$('patch-priority').value='';$('patch-evidence').value='';limit=30;render();};
    $('patch-more').onclick=()=>{limit+=30;render();};
    const cve=new URLSearchParams(location.search).get('cve')||'';
    if(CVE.test(cve)){$('patch-query').value=cve;$('patch-period').value='all';}
    load();
}
