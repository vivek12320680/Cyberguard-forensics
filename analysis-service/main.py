from fastapi import FastAPI, UploadFile, File, Form, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from typing import Optional, Dict, Any, List
import uvicorn

from parser import parse_email_content
from detector import evaluate_threat
from ip_intel import analyze_ip_address, analyze_hop_chain
from ai_investigator import run_ai_investigation_query

app = FastAPI(
    title="Email Threat Detection & Forensics Engine",
    description="SIH Capstone Engine for MIME Parsing, Geolocation, Threat Scoring, and Intelligence",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class RawEmailPayload(BaseModel):
    raw_email: str

class IPQueryPayload(BaseModel):
    ip: str

class AIQueryPayload(BaseModel):
    analysis_data: Dict[str, Any]
    query: str = Field(min_length=1, max_length=1200)
    conversation_history: List[str] = Field(default_factory=list, max_length=8)

@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "email-threat-forensics-python-engine",
        "version": "1.0.0",
        "capabilities": [
            "RFC 5322 MIME Parsing",
            "Explainable Threat Scoring",
            "SPF/DKIM/DMARC Forensics",
            "Network Geolocation",
            "In-Memory Bayesian NLP Classifier",
            "Prompt-Injection Protected AI Investigator"
        ]
    }

def process_email_bytes(raw_bytes: bytes) -> Dict[str, Any]:
    parsed = parse_email_content(raw_bytes)
    
    # Analyze IP routing hops with Geolocation
    analyzed_hops = analyze_hop_chain(parsed.get("received_hops", []))
    parsed["received_hops"] = analyzed_hops
    
    # Layered Threat Evaluation
    threat_results = evaluate_threat(parsed)
    parsed["threat_analysis"] = threat_results
    
    return parsed

@app.post("/api/analyze/raw")
def analyze_raw_email(payload: RawEmailPayload):
    if not payload.raw_email or not payload.raw_email.strip():
        raise HTTPException(status_code=400, detail="Empty email content provided")
    
    raw_bytes = payload.raw_email.encode("utf-8")
    result = process_email_bytes(raw_bytes)
    return result

@app.post("/api/analyze/file")
async def analyze_email_file(file: UploadFile = File(...)):
    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Empty file uploaded")
    
    result = process_email_bytes(raw_bytes)
    result["filename"] = file.filename
    return result

@app.post("/api/intel/ip")
def query_ip_intel(payload: IPQueryPayload):
    if not payload.ip:
        raise HTTPException(status_code=400, detail="IP address must be specified")
    return analyze_ip_address(payload.ip)

@app.post("/api/ai/explain")
def explain_investigation(payload: AIQueryPayload):
    if not payload.query:
        raise HTTPException(status_code=400, detail="Query cannot be empty")
    return run_ai_investigation_query(
        payload.analysis_data,
        payload.query,
        payload.conversation_history
    )

if __name__ == "__main__":
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
