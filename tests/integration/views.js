const fs = require("node:fs");
const vm = require("node:vm");
const assert = require("node:assert/strict");
const html = fs.readFileSync(process.argv[2],"utf8");
const script = html.split("<script>")[1].split("</script>")[0];
class Element {
  constructor(text="") {this.textContent=text;this.children=[];}
  append(child){this.children.push(child);}
  replaceChildren(){this.children=[];}
  setAttribute(name,value){this[name]=value;}
  addEventListener(name,fn){this[name]=fn;}
}
const buttons=Array.from({length:8},(_,i)=>new Element(String(i)));
const nodes={};
const get=id=>nodes[id]??=new Element();
const document={getElementById:get,querySelector:get,querySelectorAll:()=>buttons,createElement:()=>new Element()};
function test(count){
 const cases=Array.from({length:count},()=>({category:"confirmed",support:[{source:"agent_list",available:true}]}));
 get("scan").textContent=JSON.stringify({schema:2,confirmed:count,verdict:count?"UNCLEAN":"CLEAN",cases,incomplete:false,policy_available:true,collectors:[{id:"fixture",status:"completed",duration_ns:1000}]});
 vm.runInNewContext(script,{document});
 const [cards,verdict]=get("content").children;
 const egg=get("content").children.find(item=>item.textContent.startsWith("your cheat"));
 assert.deepEqual(cards.children.map(c=>c.children[1].textContent),["Legitimate","Warnings","Confirmed","Inaccessible / Not verified","Unattributed modifications"]);
 assert.equal(cards.children[2].children[0].textContent,count);
 assert.equal(verdict.textContent,count?"UNCLEAN":"CLEAN");
 assert.equal(egg?.textContent,count>=15?"your cheat has more red flags than actual features, uninstall that shit rn son":undefined);
 for(const [index,button] of buttons.entries()){
  button.click();
  assert.equal(button["aria-pressed"],"true");
  assert.equal(get("docs").hidden,index!==7);
  if(index>0&&index<7){
   const [filter,list]=get("content").children;
   filter.value="all";
   filter.onchange();
   if(index!==2||!count)assert.equal(list.children[0].textContent,"No matching observations.");
   else assert.equal(list.children.length,Math.min(count,30)+Number(count>30));
  }
 }
}
for(const count of [0,1,14,15,10000])test(count);
get("scan").textContent=JSON.stringify({schema:2,confirmed:0,verdict:"INCONCLUSIVE",cases:[],incomplete:true,policy_available:false,collectors:[{id:"agent_list",status:"skipped",reason:"Missing layout",failed_stage:"private_layout",duration_ns:0}]});
vm.runInNewContext(script,{document});
assert.equal(get("content").children[1].textContent,"INCONCLUSIVE");
assert.match(JSON.stringify(get("content").children),/Missing layout/);
get("scan").textContent="{";
vm.runInNewContext(script,{document});
assert.equal(get("content").textContent,"Report data unavailable.");
assert.match(html,/nav button:last-child\{margin-top:auto\}/);
