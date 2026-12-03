const t="sk-ant-FAKE-vibecheck-demo-000000000000";function n(e){return fetch("/api/moderate",{method:"POST",headers:{"x-api-key":t},body:e})}const o=document.querySelector("form"),c=document.querySelector("#comments");o.addEventListener("submit",e=>{e.preventDefault(),n(o.comment.value),c.innerHTML+="<li>"+o.comment.value+"</li>",o.reset()});
//# sourceMappingURL=index-demo.js.map
