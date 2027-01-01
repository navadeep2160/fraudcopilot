const el=id=>document.getElementById(id);
const strings={
en:["Check a suspicious request","What would you like to check?","Submitted text","Choose a file","Check submission","Message|Website link|UPI instruction|QR image|Android APK|Offer or listing|Recovery guidance","Checking…","Needs verification"],
hi:["संदिग्ध अनुरोध की जाँच करें","आप किसकी जाँच करना चाहते हैं?","संदेश या लिंक","फ़ाइल चुनें","जाँच करें","संदेश|वेबसाइट लिंक|यूपीआई निर्देश|क्यूआर चित्र|एंड्रॉइड ऐप|ऑफ़र|शिकायत सहायता","जाँच जारी है…","सत्यापन आवश्यक"],
te:["అనుమానాస్పద అభ్యర్థనను తనిఖీ చేయండి","దేనిని తనిఖీ చేయాలి?","సందేశం లేదా లింక్","ఫైల్ ఎంచుకోండి","తనిఖీ చేయండి","సందేశం|వెబ్ లింక్|యూపీఐ సూచన|క్యూఆర్ చిత్రం|ఆండ్రాయిడ్ యాప్|ఆఫర్|ఫిర్యాదు సహాయం","తనిఖీ జరుగుతోంది…","ధృవీకరణ అవసరం"]};
let current=null;
function translate(){const lang=el("lang").value,t=strings[lang];document.documentElement.lang=lang;["title","kindlabel","inputlabel","filelabel","run"].forEach((id,n)=>el(id).textContent=t[n]);[...el("kind").options].forEach((o,n)=>o.textContent=t[5].split("|")[n]);el("translation").hidden=lang==="en";el("translation").textContent=lang==="hi"?"मशीन अनुवाद। तकनीकी साक्ष्य अंग्रेज़ी में हैं।":"యంత్ర అనువాదం. సాంకేతిక ఆధారాలు ఆంగ్లంలో ఉన్నాయి."}
el("lang").onchange=translate;
el("kind").onchange=()=>{const k=el("kind").value,f=["apk","qr"].includes(k);el("textrow").hidden=f||k==="recovery";el("filerow").hidden=!f;el("recrow").hidden=k!=="recovery";el("file").accept=k==="qr"?"image/png,image/jpeg":".apk";if(k==="qr")el("file").setAttribute("capture","environment");else el("file").removeAttribute("capture");stopCamera();el("cameraarea").hidden=k!=="qr";el("filehint").textContent="Maximum 8 MiB."};
async function request(url,method="GET",data=null,extra={}){const r=await fetch(url,{method,cache:"no-store",headers:{"Content-Type":"application/json",...extra},body:data===null?undefined:JSON.stringify(data)});if(!r.ok)throw Error("Request failed ("+r.status+")");return r}
const token=()=>current?{"X-Job-Token":current.token}:{};
const auth=()=>({"X-Case-Key":el("key").value});
el("form").onsubmit=async e=>{e.preventDefault();el("run").disabled=true;current=null;el("summary").hidden=true;try{const k=el("kind").value,d={kind:k,value:el("value").value,language:el("lang").value};if(k==="recovery"){d.value=el("topic").value;d.description=el("description").value;Object.assign(d,recoveryFacts());if(el("txdate").value)d.transaction_date=el("txdate").value}if(["apk","qr"].includes(k)){const f=el("file").files[0];if(!f||f.size>8388608)throw Error("Choose a file up to 8 MiB");d.file=await new Promise((yes,no)=>{const r=new FileReader();r.onload=()=>yes(r.result.split(",")[1]);r.onerror=no;r.readAsDataURL(f)})}el("state").textContent=strings[d.language][6];current=await(await request("/api/jobs","POST",d)).json();const path="/api/jobs/"+current.id;let state;for(;;){state=(await(await request(path,"GET",null,token())).json()).state;if(["complete","failed"].includes(state))break;await new Promise(ok=>setTimeout(ok,250))}const result=await(await request(path+"/report.json","GET",null,token())).json();el("summary").hidden=false;el("state").textContent=state;el("decision").textContent=result.risk?.verdict==="Needs Verification"?strings[d.language][7]:(result.risk?.verdict||result.status);el("scope").textContent=[result.risk?.assessment_scope, result.kind === "recovery" ? "" : "Indicator points " + result.risk.score + "/100"].filter(Boolean).join(" · ");el("gaps").replaceChildren(...(result.risk?.not_observed||[]).map(value=>{const item=document.createElement("li");item.textContent=value;return item}));el("guidance").textContent=(result.risk?.guidance||[]).join(" ");el("evidence").replaceChildren();for(const e of result.evidence||[]){let li=document.createElement("li");li.textContent=e.value+" · "+e.location;el("evidence").append(li)}el("raw").textContent=JSON.stringify(result,null,2)}catch(e){el("state").textContent=e.message}finally{el("run").disabled=false}};
for(const b of document.querySelectorAll("[data-format]"))b.onclick=async()=>{if(!current)return;const ext=b.dataset.format,r=await request("/api/jobs/"+current.id+"/report."+ext,"GET",null,token());const a=document.createElement("a");a.href=URL.createObjectURL(await r.blob());a.download="fraudcopilot-report."+ext;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000)};
async function analyst(url,m,data,headers=auth()){try{const v=await(await request(url,m,data,headers)).json();el("review").textContent=JSON.stringify(v,null,2);if(v.case_id)el("caseid").value=v.case_id}catch(e){el("review").textContent=e.message}}
el("save").onclick=()=>current&&analyst("/api/jobs/"+current.id+"/save","POST",{}, {...auth(),...token(),"X-Retain-Details":el("retain").checked?"yes":"no"});el("queue").onclick=()=>analyst("/api/analyst/queue","GET",null);el("view").onclick=()=>analyst("/api/analyst/cases/"+encodeURIComponent(el("caseid").value),"GET",null);el("record").onclick=()=>analyst("/api/analyst/label","POST",{id:el("caseid").value,label:el("label").value,reason:el("reason").value});
if("serviceWorker" in navigator)navigator.serviceWorker.register("/sw.js").catch(()=>{});


function recoveryFacts() {
  const result = {};
  for (const field of document.querySelectorAll("[data-field]")) {
    if (field.value === "") continue;
    let value = field.value;
    if (value === "true" || value === "false") value = value === "true";
    else if (field.type === "number" && field.step === "1") value = Number(value);
    result[field.dataset.field] = value;
  }
  return result;
}

el("packform").onsubmit = async event => {
  event.preventDefault();
  try {
    const files = [...el("attachments").files];
    if (files.length > 8 || files.reduce((s, f) => s + f.size, 0) > 8388608)
      throw Error("Choose up to eight files totalling 8 MiB.");
    const attachments = [];
    for (const file of files) {
      const bytes = await file.arrayBuffer();
      const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
      const sha256 = Array.from(digest, n => n.toString(16).padStart(2, "0")).join("");
      const data = await new Promise((ok, fail) => {
        const r = new FileReader(); r.onload = () => ok(r.result.split(",")[1]);
        r.onerror = fail; r.readAsDataURL(file);
      });
      attachments.push({name: file.name, content: data, sha256});
    }
    const local = new Date(el("incident").value);
    const offset = -local.getTimezoneOffset();
    const tz = (offset >= 0 ? "+" : "-") +
      String(Math.floor(Math.abs(offset)/60)).padStart(2,"0") + ":" +
      String(Math.abs(offset)%60).padStart(2,"0");
    const body = {incident_at: el("incident").value + tz, amount: el("amount").value,
      reference: el("ref").value, payee: el("payee").value, apk_sha256: el("apkhash").value, messages:el("packmessage").value?[el("packmessage").value]:[], attachments, details: recoveryFacts()};
    const fmt = el("packformat").value;
    const r = await request("/api/evidence-pack/"+fmt, "POST", body);
    const a = document.createElement("a"); a.href = URL.createObjectURL(await r.blob());
    a.download = "reporting-draft." + fmt; a.click(); setTimeout(()=>URL.revokeObjectURL(a.href),1000);
    el("packstatus").textContent = "Draft prepared on this device.";
  } catch(e) { el("packstatus").textContent = e.message; }
};

el("code-review").onclick=()=>current&&analyst("/api/jobs/"+current.id+"/code-review","POST",{}, {...auth(),...token()});

let cameraStream = null;
function stopCamera() {
  if (cameraStream) cameraStream.getTracks().forEach(track => track.stop());
  cameraStream = null;
  el("preview").srcObject = null;
  for (const id of ["preview", "snap", "stopcamera"]) el(id).hidden = true;
}
el("camera").onclick = async () => {
  stopCamera();
  try {
    cameraStream = await navigator.mediaDevices.getUserMedia({video:{facingMode:"environment"}, audio:false});
    el("preview").srcObject = cameraStream;
    await el("preview").play();
    for (const id of ["preview", "snap", "stopcamera"]) el(id).hidden = false;
    el("camerahelp").textContent = "Point the camera at the QR code and choose a frame.";
  } catch {
    stopCamera();
    el("camerahelp").textContent = "Camera unavailable. Choose a QR image above.";
  }
};
el("stopcamera").onclick = stopCamera;
window.addEventListener("pagehide", stopCamera);
el("snap").onclick = async () => {
  try {
    const video = el("preview");
    if (!video.videoWidth) throw Error("Wait for the camera to start.");
    const canvas = document.createElement("canvas");
    const scale = Math.min(1, 1600/Math.max(video.videoWidth, video.videoHeight));
    canvas.width = Math.round(video.videoWidth*scale);
    canvas.height = Math.round(video.videoHeight*scale);
    canvas.getContext("2d").drawImage(video,0,0,canvas.width,canvas.height);
    let detected = false;
    if ("BarcodeDetector" in window) {
      try {
        const codes = await new BarcodeDetector({formats:["qr_code"]}).detect(canvas);
        detected = codes.length > 0;
      } catch { /* The private image decoder handles this frame. */ }
    }
    const image = await new Promise(resolve => canvas.toBlob(resolve, "image/png"));
    if (!image) throw Error("Camera frame unavailable.");
    const files = new DataTransfer();
    files.items.add(new File([image], "camera-qr.png", {type:"image/png"}));
    el("file").files = files.files;
    stopCamera();
    el("camerahelp").textContent = detected ? "QR located. Checking the captured image." : "Checking the captured image with the local decoder.";
    el("form").requestSubmit();
  } catch (error) { el("camerahelp").textContent = error.message; }
};

el("drift").onclick=()=>analyst("/api/analyst/drift","GET",null);
