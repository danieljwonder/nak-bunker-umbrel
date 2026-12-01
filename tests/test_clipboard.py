"""Offline UI regression checks; synthetic URI only, no signer or relays."""
import ast
import json
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]


def page():
    tree = ast.parse((ROOT / 'shim/nakbunker.py').read_text())
    return next(ast.literal_eval(n.value) for n in tree.body
                if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'PAGE' for t in n.targets))


class ClipboardTests(unittest.TestCase):
    def test_ui(self):
        script = page().split('<script>')[1].split('</script>')[0]
        script = script.replace('__DEFAULT_RELAYS__', '[]')
        harness = r'''
const vm = require('node:vm'), assert = require('node:assert/strict');
const uri='bunker://synthetic?relay=wss%3A%2F%2Fexample.invalid&secret=test-only';
const elements={};
for(const id of ['app','buri','reveal-uri','copy-status']) elements[id]={textContent:'',value:'',hidden:true,setAttribute(k,v){this[k]=v},focus(){},select(){this.selected=true}};
const state={state:'running',bunker_uri:uri,relays:[],relay_status:{},clients:[],notify:{},log:[]};
const context=vm.createContext({navigator:{},document:{querySelector:s=>elements[s.slice(1)],addEventListener(){}},fetch:async()=>({json:async()=>state}),setInterval(){},setTimeout(){},alert(){throw Error('Unexpected alert')}});
vm.runInContext(SOURCE,context);
(async()=>{
await vm.runInContext('load()',context);
assert.match(elements.app.innerHTML,/Reveal secret/);
assert.ok(!elements.app.innerHTML.includes('secret=test-only'),'secret must not be serialized into handlers or markup');
await vm.runInContext('copyuri()',context);
assert.match(elements['copy-status'].textContent,/Reveal secret/);
vm.runInContext('revealuri()',context);
assert.equal(elements.buri.value,uri);
assert.equal(elements.buri.hidden,false);
assert.equal(elements.buri.selected,true);
vm.runInContext('revealuri()',context);
assert.equal(elements.buri.hidden,true);
assert.equal(elements.buri.value,'');
context.navigator.clipboard={writeText:async()=>{throw Error('denied')}};
await vm.runInContext('copyuri()',context);
assert.match(elements['copy-status'].textContent,/Reveal secret/);
let copied='';context.navigator.clipboard.writeText=async text=>{copied=text};
await vm.runInContext('copyuri()',context);
assert.equal(copied,uri);assert.equal(elements['copy-status'].textContent,'Copied');
vm.runInContext('revealuri()',context);
await vm.runInContext('load()',context);
assert.equal(elements.buri.value,uri,'polling must not interrupt manual selection');
console.log('PASS: unavailable, denied, success, reveal/hide, polling; synthetic URI only');
})().catch(e=>{console.error(e);process.exitCode=1});
'''.replace('SOURCE', json.dumps(script))
        result = subprocess.run(['node', '-'], input=harness, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        print(result.stdout.strip())


if __name__ == '__main__':
    unittest.main()
