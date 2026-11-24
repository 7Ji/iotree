// Execute the shipped UI script with synthetic DOM objects, without a browser.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const input = JSON.parse(fs.readFileSync(0, 'utf8'));

class Element {
    constructor(dataset = {}) {
        this.dataset = dataset;
        this.style = {};
        this.attributes = {};
        this.listeners = {};
        this.parts = new Map();
        this.value = '';
        this.open = false;
        this.clientWidth = 1400;
        this.clientHeight = 900;
    }
    setAttribute(key, value) { this.attributes[key] = String(value); }
    addEventListener(key, fn) { this.listeners[key] = fn; }
    querySelector(selector) {
        if (!this.parts.has(selector)) this.parts.set(selector, new Element());
        return this.parts.get(selector);
    }
    showModal() { this.open = true; }
    close() { this.open = false; }
    scrollTo() {}
    scrollIntoView() { this.scrolledIntoView = true; }
    getBoundingClientRect() { return {left: 100, right: 500, top: 100, bottom: 500}; }
}
const elements = new Map();
const document = {
    listeners: {},
    getElementById(id) {
        if (!elements.has(id)) elements.set(id, new Element());
        return elements.get(id);
    },
    addEventListener(key, fn) { this.listeners[key] = fn; }
};
document.getElementById('diagram-data').textContent = JSON.stringify(input.data);
const devices = input.data.nodes.map(n => new Element({nodeId: n.id}));
const edges = input.data.edges.map((e, index) => new Element({child: e.child, edgeId: String(index)}));
document.getElementById('diagram').querySelectorAll = selector => selector === '.device-node' ? devices : edges;

vm.runInNewContext(input.script + (input.graphChecks ? input.graphChecks : input.entryOnly ? `
assert.equal(document.getElementById('info').open,expectInfo);
document.getElementById('show-info').onclick();
assert.equal(document.getElementById('info').open,true);
document.getElementById('close-info').onclick();
assert.equal(document.getElementById('info').open,false);
` : `
assert.equal(document.getElementById('info').open,true);
assert.equal([...nodeElements.values()].filter(e=>e.style.display==='none').length,0);
const branch=data.nodes.find(n=>n.kind==='pci');
const leaf=data.nodes.find(n=>n.kind==='usb');
const toggle=nodeElements.get(branch.id).querySelector('.toggle');
toggle.closest=()=>nodeElements.get(branch.id);
svg.listeners.click({target:{closest:selector=>selector==='.toggle'?toggle:null}});
assert.equal(nodeElements.get(leaf.id).style.display,'none');
assert.equal(collapsed.has(branch.id),true);

const search=document.getElementById('search');
search.value='needle';search.listeners.input({target:search});
assert.equal(nodeElements.get(leaf.id).style.display,'');
assert.equal(nodeElements.get(branch.id).style.display,'');
assert.equal(collapsed.has(branch.id),true);
search.value='';search.listeners.input({target:search});
assert.equal(nodeElements.get(leaf.id).style.display,'none');
assert.equal(collapsed.has(branch.id),true);

document.getElementById('collapse').onclick();
assert.equal([...nodeElements.values()].filter(e=>e.style.display!=='none').length,1);
search.value='needle';search.listeners.input({target:search});
assert.equal(nodeElements.get(leaf.id).style.display,'');
search.value='';search.listeners.input({target:search});
assert.equal([...nodeElements.values()].filter(e=>e.style.display!=='none').length,1);
document.getElementById('expand').onclick();
assert.equal([...nodeElements.values()].filter(e=>e.style.display==='none').length,0);

svg.listeners.click({target:{closest:selector=>selector==='.device-node'?nodeElements.get(leaf.id):null}});
for(const source of ['usb/speed','usb/serial'])assert.ok(document.getElementById('inspector-data').innerHTML.split(String.fromCharCode(10)).some(line=>line.includes('<mark>')&&line.includes(source)));
assert.equal(document.getElementById('inspector').open,true);
assert.equal(JSON.parse(document.getElementById('inspector-data').textContent).id,leaf.id);
document.getElementById('close-inspector').onclick();
assert.equal(document.getElementById('inspector').open,false);
const info=document.getElementById('info'),inspector=document.getElementById('inspector');
const diagnosticLink={dataset:{detailNode:leaf.id}};
for(const closeMethod of ['button','backdrop','native-close']){
 info.showModal();info.scrollTop=420;
 const stateBefore=[...collapsed];
 document.listeners.click({target:{closest:()=>diagnosticLink}});
 assert.equal(inspector.open,true);
 assert.ok(document.getElementById('inspector-data').innerHTML.includes('<mark>'));
 assert.equal(document.getElementById('inspector-data').querySelector('mark').scrolledIntoView,true);
 assert.equal(info.open,true,'Info must remain open underneath details');
 assert.equal(info.scrollTop,420);
 if(closeMethod==='button')document.getElementById('close-inspector').onclick();
 else if(closeMethod==='backdrop'){
  const outside={target:inspector,clientX:50,clientY:50};
  inspector.listeners.pointerdown(outside);inspector.listeners.click(outside);
 }else inspector.close(); // Native Escape closes only the top modal.
 assert.equal(inspector.open,false);
 assert.equal(info.open,true);
 assert.equal(info.scrollTop,420,'Returning from details must preserve Info position');
 assert.deepEqual([...collapsed],stateBefore);
}
const missingLink={dataset:{detailNode:'diagnostic:class/net/lo'}};
document.listeners.click({target:{closest:()=>missingLink}});
assert.equal(document.getElementById('inspector-title').textContent,'class/net/lo');
for(const source of ['class/net/lo/speed','class/net/lo/duplex'])assert.ok(document.getElementById('inspector-data').innerHTML.split(String.fromCharCode(10)).some(line=>line.includes('<mark>')&&line.includes(source)));
assert.equal(info.open,true);
document.getElementById('close-inspector').onclick();
info.close();showDetails(leaf.id);
document.getElementById('close-inspector').onclick();
assert.equal(info.open,false,'Diagram details must return to the diagram');
for(const id of ['info','inspector']){
 const dialog=document.getElementById(id);dialog.showModal();
 const inside={target:dialog,clientX:200,clientY:200};
 dialog.listeners.pointerdown(inside);dialog.listeners.click(inside);
 assert.equal(dialog.open,true);
 const outside={target:dialog,clientX:50,clientY:50};
 dialog.listeners.pointerdown(outside);dialog.listeners.click(outside);
 assert.equal(dialog.open,false);
}
`), {document, assert, expectInfo: input.expectInfo, expected: input.expected});
