import os
import sys
import json
import uuid
import asyncio
import logging
from pathlib import Path
from typing import Optional
from datetime import datetime

from fastapi import FastAPI, UploadFile, File, Form, HTTPException, BackgroundTasks
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, FileResponse, JSONResponse
from fastapi.requests import Request
import shutil

sys.path.insert(0, str(Path(__file__).parent))

from modules.memory_parser import MemoryParser
from modules.process_analyzer import ProcessAnalyzer
from modules.ai_detection import AIDetectionEngine
from modules.malware_scanner import MalwareScanner
from modules.ioc_extractor import IOCExtractor
from modules.timeline_engine import TimelineEngine
from modules.report_generator import ReportGenerator

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(title="AI Memory Forensics Framework", version="2.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

BASE_DIR = Path(__file__).parent.parent
UPLOAD_DIR = BASE_DIR / "uploads"
REPORT_DIR = BASE_DIR / "reports"
YARA_DIR = BASE_DIR / "yara_rules"
FRONTEND_DIR = BASE_DIR / "frontend"

for d in [UPLOAD_DIR, REPORT_DIR, YARA_DIR]:
    d.mkdir(exist_ok=True)

app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR / "static")), name="static")
app.mount("/reports", StaticFiles(directory=str(REPORT_DIR)), name="reports")
templates = Jinja2Templates(directory=str(FRONTEND_DIR / "templates"))

# In-memory job store
jobs: dict = {}


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})


@app.post("/api/analyze")
async def analyze(
    background_tasks: BackgroundTasks,
    file: Optional[UploadFile] = File(None),
    file_path: Optional[str] = Form(None),
    virustotal_api_key: Optional[str] = Form(None),
):
    job_id = str(uuid.uuid4())
    dump_path = None

    if file and file.filename:
        dest = UPLOAD_DIR / f"{job_id}_{file.filename}"
        with open(dest, "wb") as f:
            shutil.copyfileobj(file.file, f)
        dump_path = str(dest)
    elif file_path:
        p = Path(file_path.strip())
        if not p.exists():
            raise HTTPException(status_code=400, detail=f"File not found: {file_path}")
        dump_path = str(p)
    else:
        raise HTTPException(status_code=400, detail="Provide a file upload or a file path.")

    jobs[job_id] = {
        "id": job_id,
        "status": "queued",
        "progress": 0,
        "stage": "Queued",
        "dump_path": dump_path,
        "created_at": datetime.utcnow().isoformat(),
        "results": None,
        "error": None,
    }

    background_tasks.add_task(run_analysis, job_id, dump_path, virustotal_api_key)
    return {"job_id": job_id}


@app.get("/api/job/{job_id}")
async def get_job(job_id: str):
    if job_id not in jobs:
        raise HTTPException(status_code=404, detail="Job not found")
    return jobs[job_id]


@app.get("/api/jobs")
async def list_jobs():
    return list(jobs.values())


@app.get("/api/report/{job_id}")
async def download_report(job_id: str):
    path = REPORT_DIR / f"{job_id}.pdf"
    if not path.exists():
        raise HTTPException(status_code=404, detail="Report not found")
    return FileResponse(str(path), media_type="application/pdf", filename=f"forensic_report_{job_id[:8]}.pdf")


def update_job(job_id: str, **kwargs):
    if job_id in jobs:
        jobs[job_id].update(kwargs)


async def run_analysis(job_id: str, dump_path: str, vt_key: Optional[str]):
    try:
        update_job(job_id, status="running", progress=5, stage="Parsing memory dump")

        # 1. Memory Parser
        parser = MemoryParser(dump_path)
        mem_artifacts = await asyncio.to_thread(parser.parse)
        update_job(job_id, progress=20, stage="Analyzing processes")

        # 2. Process Analyzer
        proc_analyzer = ProcessAnalyzer(mem_artifacts)
        proc_results = await asyncio.to_thread(proc_analyzer.analyze)
        update_job(job_id, progress=35, stage="Running AI anomaly detection")

        # 3. AI Detection Engine
        ai_engine = AIDetectionEngine(mem_artifacts, proc_results)
        ai_results = await asyncio.to_thread(ai_engine.detect)
        update_job(job_id, progress=50, stage="Scanning for malware signatures")

        # 4. Malware Scanner
        scanner = MalwareScanner(dump_path, str(YARA_DIR))
        scan_results = await asyncio.to_thread(scanner.scan)
        update_job(job_id, progress=65, stage="Extracting IOCs")

        # 5. IOC Extractor
        ioc_extractor = IOCExtractor(mem_artifacts, proc_results, ai_results)
        ioc_results = await asyncio.to_thread(ioc_extractor.extract)
        update_job(job_id, progress=78, stage="Reconstructing attack timeline")

        # 6. Timeline Engine
        timeline_engine = TimelineEngine(mem_artifacts, proc_results, ai_results, ioc_results)
        timeline = await asyncio.to_thread(timeline_engine.reconstruct)
        update_job(job_id, progress=90, stage="Generating forensic report")

        # 7. Report Generator
        report_gen = ReportGenerator(
            job_id=job_id,
            dump_path=dump_path,
            mem_artifacts=mem_artifacts,
            proc_results=proc_results,
            ai_results=ai_results,
            scan_results=scan_results,
            ioc_results=ioc_results,
            timeline=timeline,
            output_dir=str(REPORT_DIR),
        )
        report_path = await asyncio.to_thread(report_gen.generate)
        update_job(job_id, progress=100, stage="Complete")

        results = {
            "memory_artifacts": mem_artifacts,
            "processes": proc_results,
            "ai_detection": ai_results,
            "malware_scan": scan_results,
            "iocs": ioc_results,
            "timeline": timeline,
            "report_path": report_path,
            "severity_score": ai_results.get("severity_score", 0),
            "threat_count": len(ai_results.get("threats", [])),
        }
        update_job(job_id, status="complete", results=results)

    except Exception as e:
        logger.exception(f"Analysis failed for job {job_id}")
        update_job(job_id, status="error", error=str(e), stage="Failed")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
