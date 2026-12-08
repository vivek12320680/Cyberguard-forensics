import axios from 'axios';
import bcrypt from 'bcryptjs';
import fs from 'fs';
import path from 'path';
import { Analysis } from '../models/Analysis';
import { Case } from '../models/Case';
import { User } from '../models/User';
import { config } from '../config';

export async function seedDemoDataIfNeeded(): Promise<void> {
  try {
    if (!config.DEMO_MODE) return;
    if (!config.DEMO_ADMIN_EMAIL || !config.DEMO_ADMIN_PASSWORD) {
      throw new Error('Demo seeding requires DEMO_ADMIN_EMAIL and DEMO_ADMIN_PASSWORD.');
    }
    if (Boolean(config.DEMO_USER_EMAIL) !== Boolean(config.DEMO_USER_PASSWORD)) {
      throw new Error('DEMO_USER_EMAIL and DEMO_USER_PASSWORD must be set together.');
    }
    if (await Analysis.countDocuments() > 0) {
      console.log('Forensic records already exist. Skipping demo seed.');
      return;
    }

    let admin = await User.findOne({ email: config.DEMO_ADMIN_EMAIL });
    if (!admin) {
      const passwordHash = await bcrypt.hash(config.DEMO_ADMIN_PASSWORD, 12);
      admin = await User.create({
        name: 'Lead Forensics Analyst',
        email: config.DEMO_ADMIN_EMAIL,
        passwordHash,
        role: 'admin',
        organization: 'CERT Cyber Forensics Division',
        mustChangePassword: false
      });
    }
    if (config.DEMO_USER_EMAIL && config.DEMO_USER_PASSWORD && !(await User.exists({ email: config.DEMO_USER_EMAIL }))) {
      await User.create({
        name: 'Demonstration User',
        email: config.DEMO_USER_EMAIL,
        passwordHash: await bcrypt.hash(config.DEMO_USER_PASSWORD, 12),
        role: 'user',
        organization: 'Demonstration Workspace'
      });
    }

    const fixturesDir = path.resolve(__dirname, '../../../sample-fixtures');
    const fixtureFiles = [
      'phishing_account_suspension.eml',
      'bec_wire_transfer.eml',
      'malicious_attachment_invoice.eml',
      'legitimate_newsletter.eml'
    ];
    const analyzedFixtures: Array<{ filename: string; rawContent: string; parsed: any }> = [];

    for (const filename of fixtureFiles) {
      const filePath = path.join(fixturesDir, filename);
      if (!fs.existsSync(filePath)) continue;

      const rawContent = fs.readFileSync(filePath, 'utf-8');
      try {
        const response = await axios.post(
          `${config.PYTHON_SERVICE_URL}/api/analyze/raw`,
          { raw_email: rawContent },
          { timeout: 6000 }
        );
        analyzedFixtures.push({ filename, rawContent, parsed: response.data });
      } catch (error) {
        console.error(`Unable to seed demo fixtures: analysis engine failed on ${filename}.`, error);
        return;
      }
    }

    const createdAnalyses = [];
    for (const fixture of analyzedFixtures) {
      const parsed = fixture.parsed;
      const analysis = await Analysis.create({
        userId: admin._id,
        filename: fixture.filename,
        rawEmailSnippet: fixture.rawContent.substring(0, 500),
        rawEmailContent: fixture.rawContent,
        metadata: parsed.metadata,
        headers: parsed.headers,
        received_hops: parsed.received_hops,
        auth_headers: parsed.auth_headers,
        content: parsed.content,
        urls: parsed.urls,
        attachments: parsed.attachments,
        threat_analysis: parsed.threat_analysis
      });
      createdAnalyses.push(analysis);
    }

    if (createdAnalyses.length > 0) {
      const associatedAnalyses = createdAnalyses.slice(0, 2);
      await Case.create({
        caseId: `CASE-${new Date().getFullYear()}-1001`,
        title: 'Email Threat Triage Demonstration',
        description: 'Demonstration case built from the same deterministic analyzer used for submitted emails.',
        severity: createdAnalyses[0].threat_analysis.severity,
        status: 'Investigating',
        assignedAnalyst: admin.name,
        createdBy: admin._id,
        associatedAnalyses: associatedAnalyses.map((analysis) => analysis._id),
        notes: [
          {
            noteId: 'note_101',
            author: admin.name,
            text: 'Review the recorded rule-based findings and validate sender and network evidence before taking action.',
            createdAt: new Date()
          }
        ],
        evidenceItems: associatedAnalyses.map((analysis, index) => ({
          evidenceId: `ev_${index + 1}`,
          name: analysis.filename || `email_${analysis._id}.eml`,
          type: 'raw_email',
          sha256: analysis.metadata.sha256,
          verified: true,
          addedAt: new Date()
        })),
        timeline: [
          {
            eventId: 'evt_1',
            type: 'DEMO_CASE_CREATED',
            description: 'Demo case created from analyzed email fixtures.',
            user: admin.name,
            timestamp: new Date()
          }
        ]
      });
      console.log(`Seeded ${createdAnalyses.length} demo analyses using the Python analysis engine.`);
    }
  } catch (error) {
    console.error('Error seeding demo data:', error);
  }
}
