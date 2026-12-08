Add-Type -AssemblyName System.Speech
$synth = New-Object System.Speech.Synthesis.SpeechSynthesizer
$synth.Rate = 0
$synth.Volume = 100

$outputPath = "C:\Users\ABC\.gemini\antigravity-ide\brain\b6ca71c7-a306-4f66-832a-9bc34e444e62\project_walkthrough_narration.wav"
$synth.SetOutputToWaveFile($outputPath)

$narration = @"
Welcome to the CyberGuard Forensics demonstration. This platform is an AI-powered email threat detection, geolocation, and digital forensics intelligence suite developed for the Smart India Hackathon Capstone.

Section One: Executive Dashboard.
Upon authenticating to the platform, analysts are presented with a real-time operational dashboard. This dashboard tracks ingested emails, suspicious anomalies, high-risk investigations, and active forensic cases. Interactive velocity charts and severity breakdown charts provide immediate situational awareness.

Section Two: Email Ingestion and Parsing.
Analysts can paste raw RFC 5322 email headers or upload standard .eml containers. The platform includes one-click presets for common threat vectors including PayPal credential harvesting, executive wire transfer fraud, and disguised executable attachments. 

Section Three: Explainable Threat Scoring.
Unlike black-box models, CyberGuard provides a transparent threat score from zero to one hundred with clear mathematical point weights. Individual signals explain exactly why an email was flagged, such as SPF hard failure, domain typosquatting, deceptive anchor text, and Bayesian natural language cues.

Section Four: Cryptographic Chain of Custody.
In compliance with ISO/IEC 27037 standards, every email container is immutably hashed with SHA-256 upon arrival. Analysts can verify this digest at any time to guarantee evidentiary integrity.

Section Five: IP Geolocation and Network Routing.
The platform inspects intermediate Received headers, extracts public MTA hops, and visualizes the geographic transit path on an interactive world map, identifying suspicious bulletproof hosting providers and autonomous system details.

Section Six: Forensic Case Management and PDF Reports.
Investigations can be escalated into formal case files with chronological event timelines and analyst notes. Finally, official PDF forensic reports can be downloaded with one click for executive briefing or legal submission.

Thank you for exploring CyberGuard Forensics.
"@

$synth.Speak($narration)
$synth.Dispose()
Write-Output "Narration generated successfully at: $outputPath"
