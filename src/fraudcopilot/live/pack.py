"""Transient, locally rendered reporting drafts with an attachment digest inventory."""
import base64
from datetime import datetime
import hashlib
from fraudcopilot.shield.rbi import assess_case, rupees


def build(data):
    time=datetime.fromisoformat(data["incident_at"])
    if time.tzinfo is None:raise ValueError("Incident time must include timezone")
    amount=rupees(data["amount"])
    def field(name):
        s=data.get(name,"")
        if not isinstance(s,str) or len(s)>200:raise ValueError("Invalid "+name)
        return s
    files=data.get("attachments",[])
    if not isinstance(files,list) or len(files)>8:raise ValueError("Attachment count")
    inventory=[]
    for item in files:
        name=item["name"]
        if not isinstance(name,str) or not name or len(name)>100:raise ValueError("Attachment name")
        buf=base64.b64decode(item["content"],validate=True)
        digest=hashlib.sha256(buf).hexdigest()
        if item.get("sha256",digest)!=digest:raise ValueError("Attachment changed")
        inventory.append({"name":name,"sha256":digest,"bytes":len(buf)})
    recovery=assess_case(dict(data.get("details",{}),transaction_date=time.date().isoformat()))
    ref=field("reference")
    timeline=[{"time":time.isoformat(),"event":"Reported transaction","amount_inr":str(amount),"reference":ref,"payee":field("payee")}]
    return {"timeline":timeline,"attachment_inventory":inventory,"recovery":recovery,
            "drafts":[{"recipient":"Bank","text":f"Please record a disputed transaction of INR {amount} on {time.date()}, reference {ref}. Please provide a complaint number."},
                      {"recipient":"National Cyber Crime Reporting Portal or 1930","text":"Provide the time, amount, bank and reference above. Keep the acknowledgement.",
                       "source":"https://cybercrime.gov.in/","checked":"2026-12-30"},
                      {"recipient":"Chakshu","text":"For suspected fraud communications. Report an actual financial loss to the bank and national cybercrime channel.",
                       "source":"https://sancharsaathi.gov.in/sfc/","checked":"2026-12-30"}]}
