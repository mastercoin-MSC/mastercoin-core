import { createPropertyDossier, addPropertyAsset, addPersonalRecord, createDcanAnchor, dcanAnchorBadge, createPropertyHealthReport, transfer_property_dossier, createPropertyVault, createListing, createSignedBrokerAgreement, evaluateClosingGate, computeClosingSplit, toCsv } from './property_mls_engine.mjs';
const dossier = createPropertyDossier({id:'dossier-1', propertyId:'property-1'});
addPropertyAsset(dossier, {kind:'deed', title:'Recorded deed'});
addPersonalRecord(dossier, {kind:'birth', title:'Owner birth record'});
const badge = dcanAnchorBadge(createDcanAnchor('abcd'));
const report = createPropertyHealthReport({dossierId:dossier.id, scores:{structure:9000,roof:8500,plumbing:8000,electrical:9000,hvac:8000}, verifierId:'verifier-1', verifierSignature:'sig-1'});
function setText(id, text){ const el=document.getElementById(id); if(el) el.textContent=text; }
const list=document.getElementById('assets');
if(list){ for(const a of dossier.propertyAssets){ const li=document.createElement('li'); li.textContent=a.kind+': '+a.title+' — DCAN '+badge.sizeBytes+' bytes'; list.appendChild(li); } }
setText('score','Score: '+report.scoreBps+' bps'); setText('discount','Insurer discount: '+report.insurerDiscountPercent+'%');
const vault=createPropertyVault({id:'vault-1', owner:'seller'}); createListing(vault,{propertyId:'property-1', priceCents:50000000});
const agreement=createSignedBrokerAgreement({sellerSignature:'seller-sig', brokerSignature:'broker-sig', feeBps:250});
const gate=evaluateClosingGate([{type:'Inspection',signed:true},{type:'Appraisal',signed:true},{type:'Financing',signed:true},{type:'Title & Lien',signed:true}]);
const split=computeClosingSplit({priceCents:50000000, brokerFeeBps:agreement.feeBps, titleFeeCents:100000, taxCents:50000});
setText('closingOut', JSON.stringify({agreement, gate, split, csvHeader: toCsv([{item:'deed', note:'=safe'}]).split('\n')[0]}, null, 2));
const btn=document.getElementById('transferBtn'); if(btn) btn.addEventListener('click',()=>{ const p=transfer_property_dossier(dossier,{toVaultId:'vault-2'}); setText('transferOut', JSON.stringify(p,null,2)); });
