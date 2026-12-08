const axios = require('axios');
const mongoose = require('mongoose');
const FormData = require('form-data');
const { inflateSync } = require('zlib');
const { ThreatIntelService } = require('./dist/services/threatIntelService');

const TEST_ADMIN_EMAIL = process.env.TEST_ADMIN_EMAIL;
const TEST_ADMIN_PASSWORD = process.env.TEST_ADMIN_PASSWORD;
const TEST_ADMIN_NEW_PASSWORD = process.env.TEST_ADMIN_NEW_PASSWORD;

function extractPdfText(pdfBuffer) {
  const pdfSource = Buffer.from(pdfBuffer).toString('latin1');
  const streamPattern = /<<(?:.|\r|\n)*?>>\s*stream\r?\n([\s\S]*?)\r?\nendstream/g;
  const textStreams = [];
  let match;

  while ((match = streamPattern.exec(pdfSource)) !== null) {
    try {
      const stream = Buffer.from(match[1], 'latin1');
      const decoded = /\/FlateDecode/.test(match[0]) ? inflateSync(stream) : stream;
      const content = decoded.toString('latin1');
      const textArrays = [...content.matchAll(/\[((?:.|\r|\n)*?)\]\s*TJ/g)];
      for (const textArray of textArrays) {
        const segments = [...textArray[1].matchAll(/<([0-9a-f]+)>/gi)]
          .map((segment) => Buffer.from(segment[1], 'hex').toString('latin1'));
        if (segments.length > 0) textStreams.push(segments.join(''));
      }
    } catch (error) {
      throw new Error(`Failed to decode a PDF text stream: ${error.message}`);
    }
  }

  return textStreams.join('\n');
}

async function runTestSuite() {
  console.log('================================================================');
  console.log('CYBERGUARD FORENSICS — COMPREHENSIVE E2E & SECURITY VERIFICATION');
  console.log('================================================================\n');

  let passed = 0;
  let failed = 0;
  let total = 0;

  function assert(condition, name) {
    total++;
    if (condition) {
      console.log(`[PASS] Test ${total}: ${name}`);
      passed++;
    } else {
      console.error(`[FAIL] Test ${total}: ${name}`);
      failed++;
    }
  }

  try {
    if (!TEST_ADMIN_EMAIL || !TEST_ADMIN_PASSWORD || !TEST_ADMIN_NEW_PASSWORD) {
      throw new Error('Set TEST_ADMIN_EMAIL, TEST_ADMIN_PASSWORD, and TEST_ADMIN_NEW_PASSWORD for the isolated test administrator.');
    }

    // 1. Python Health
    const pyHealth = await axios.get('http://127.0.0.1:8000/health');
    assert(pyHealth.status === 200 && pyHealth.data.status === 'healthy', 'Python FastAPI Forensic Engine Healthcheck');

    // 2. Node Backend Health
    const nodeHealth = await axios.get('http://127.0.0.1:5000/health');
    assert(nodeHealth.status === 200 && nodeHealth.data.database === 'connected', 'Node.js Express Backend Health & MongoDB Connection');

    const invalidResetRequest = await axios.post(
      'http://127.0.0.1:5000/api/auth/forgot-password',
      { email: 'not-an-email' }
    ).catch((err) => err.response);
    assert(
      invalidResetRequest?.status === 400,
      'Forgot-password endpoint rejects malformed email input'
    );
    const invalidResetCompletion = await axios.post(
      'http://127.0.0.1:5000/api/auth/reset-password',
      { token: 'invalid', newPassword: 'LongEnoughPassword@2026' }
    ).catch((err) => err.response);
    assert(
      invalidResetCompletion?.status === 400,
      'Password reset completion rejects malformed one-time tokens'
    );
    const shortResetPassword = await axios.post(
      'http://127.0.0.1:5000/api/auth/reset-password',
      { token: 'a'.repeat(64), newPassword: 'short' }
    ).catch((err) => err.response);
    assert(
      shortResetPassword?.status === 400,
      'Password reset completion enforces the minimum new-password length'
    );
    const oversizedResetPassword = await axios.post(
      'http://127.0.0.1:5000/api/auth/reset-password',
      { token: 'a'.repeat(64), newPassword: 'a'.repeat(73) }
    ).catch((err) => err.response);
    assert(
      oversizedResetPassword?.status === 400 &&
      oversizedResetPassword.data.error.includes('72 UTF-8 bytes'),
      'Password reset completion rejects inputs beyond bcrypt’s safe byte limit'
    );
    if (process.env.TEST_EXPECT_SMTP_DISABLED === 'true') {
      const resetForKnownEmail = await axios.post(
        'http://127.0.0.1:5000/api/auth/forgot-password',
        { email: TEST_ADMIN_EMAIL }
      ).catch((err) => err.response);
      const resetForUnknownEmail = await axios.post(
        'http://127.0.0.1:5000/api/auth/forgot-password',
        { email: `unknown_${Date.now()}@test.org` }
      ).catch((err) => err.response);
      assert(
        resetForKnownEmail?.status === 503 &&
        resetForUnknownEmail?.status === 503 &&
        resetForKnownEmail.data.error === resetForUnknownEmail.data.error,
        'Forgot-password reports unconfigured SMTP consistently without revealing account existence'
      );
    }

    // 3. Password Policy Validation (Negative Test: short password)
    let passwordRejected = false;
    try {
      await axios.post('http://127.0.0.1:5000/api/auth/register', {
        name: 'Weak Pass Test',
        email: `weak_${Date.now()}@test.org`,
        password: 'short'
      });
    } catch (err) {
      passwordRejected = err.response?.status === 400;
    }
    assert(passwordRejected, 'Password Policy Enforcement: Rejects passwords shorter than 8 characters');

    // 4. Role Escalation Resistance (Negative Test: attempt self-registration as admin)
    const testUserEmail = `reguser_${Date.now()}@corporate.org`;
    const regRes = await axios.post('http://127.0.0.1:5000/api/auth/register', {
      name: 'Regular Test User',
      email: testUserEmail,
      password: 'RegularPassword@2026',
      role: 'admin' // Attempting privilege escalation
    });
    assert(
      regRes.status === 201 && regRes.data.user.role === 'user',
      'Role Escalation Defense: Client cannot self-assign "admin" role (assigned "user")'
    );
    const userTokenA = regRes.data.token;
    const authHeadersA = { headers: { Authorization: `Bearer ${userTokenA}` } };

    // 5. Admin Authentication
    const adminLoginRes = await axios.post('http://127.0.0.1:5000/api/auth/login', {
      email: TEST_ADMIN_EMAIL,
      password: TEST_ADMIN_PASSWORD
    });
    assert(
      adminLoginRes.status === 200 &&
      adminLoginRes.data.token &&
      adminLoginRes.data.user.mustChangePassword === true,
      'Securely bootstrapped administrator login requires a first-login password change'
    );
    const initialAdminHeaders = { headers: { Authorization: `Bearer ${adminLoginRes.data.token}` } };

    let restrictedUntilPasswordChange = false;
    try {
      await axios.get('http://127.0.0.1:5000/api/admin/system-health', initialAdminHeaders);
    } catch (err) {
      restrictedUntilPasswordChange =
        err.response?.status === 403 &&
        err.response?.data?.code === 'PASSWORD_CHANGE_REQUIRED';
    }
    assert(restrictedUntilPasswordChange, 'Administrator access is restricted until the initial password is changed');

    const passwordChangeResponse = await axios.post(
      'http://127.0.0.1:5000/api/auth/change-password',
      { currentPassword: TEST_ADMIN_PASSWORD, newPassword: TEST_ADMIN_NEW_PASSWORD },
      initialAdminHeaders
    );
    let oldAdminSessionRejected = false;
    try {
      await axios.get('http://127.0.0.1:5000/api/auth/me', initialAdminHeaders);
    } catch (err) {
      oldAdminSessionRejected = err.response?.status === 401;
    }
    assert(
      passwordChangeResponse.status === 200 &&
      typeof passwordChangeResponse.data.token === 'string' &&
      oldAdminSessionRejected,
      'Changing the bootstrap password issues a replacement session and invalidates the old token'
    );
    const changedAdminHeaders = {
      headers: { Authorization: `Bearer ${passwordChangeResponse.data.token}` }
    };
    const changedPasswordProfile = await axios.get('http://127.0.0.1:5000/api/auth/me', changedAdminHeaders);
    assert(
      changedPasswordProfile.data.user.mustChangePassword === false,
      'Changed-password session can access the profile and clears the forced-change state'
    );

    const authenticatedAdminRes = await axios.post('http://127.0.0.1:5000/api/auth/login', {
      email: TEST_ADMIN_EMAIL,
      password: TEST_ADMIN_NEW_PASSWORD
    });
    assert(
      authenticatedAdminRes.status === 200 &&
      authenticatedAdminRes.data.token &&
      authenticatedAdminRes.data.user.mustChangePassword === false,
      'Administrator can sign in using the newly established password'
    );
    const adminAuthHeaders = {
      headers: { Authorization: `Bearer ${authenticatedAdminRes.data.token}` }
    };

    const healthRes = await axios.get('http://127.0.0.1:5000/api/admin/system-health', adminAuthHeaders);
    assert(
      healthRes.status === 200 && healthRes.data.services.database.status === 'ONLINE',
      'Administrator system-health API reports live MongoDB state'
    );

    const savedVirusTotalKey = process.env.VIRUSTOTAL_API_KEY;
    const originalAxiosGet = axios.get;
    try {
      delete process.env.VIRUSTOTAL_API_KEY;
      let unexpectedLookup = false;
      axios.get = async () => {
        unexpectedLookup = true;
        throw new Error('A lookup should not occur without a configured API key.');
      };
      const unconfiguredLookup = await ThreatIntelService.checkUrlVirusTotal(
        'https://example.test/path',
        'https://example.test/path'
      );
      assert(
        unconfiguredLookup.status === 'UNCONFIGURED' &&
        unconfiguredLookup.checked === false &&
        !unexpectedLookup,
        'VirusTotal URL lookups are disabled without an API key'
      );

      process.env.VIRUSTOTAL_API_KEY = 'test-key-not-used-for-network';
      axios.get = async (url) => {
        if (!url.startsWith('https://www.virustotal.com/api/v3/urls/')) {
          throw new Error('Unexpected mocked VirusTotal endpoint.');
        }
        return {
          data: {
            data: {
              attributes: {
                last_analysis_stats: { malicious: 3, suspicious: 0, harmless: 7, undetected: 2 },
                reputation: -10,
                last_analysis_date: 1796600000
              }
            }
          }
        };
      };
      const mockedUrlReport = await ThreatIntelService.checkUrlVirusTotal(
        'https://example.test/path',
        'https://example.test/path'
      );
      assert(
        mockedUrlReport.status === 'COMPLETED' &&
        mockedUrlReport.verdict === 'MALICIOUS' &&
        mockedUrlReport.notice.includes('not independent confirmation'),
        'VirusTotal URL reports preserve engine evidence and avoid claiming independent confirmation'
      );

      axios.get = async () => {
        const error = new Error('rate limit');
        error.response = { status: 429 };
        throw error;
      };
      const rateLimitedLookup = await ThreatIntelService.checkUrlVirusTotal(
        'https://example.test/rate-limited',
        'https://example.test/rate-limited'
      );
      assert(
        rateLimitedLookup.status === 'UNAVAILABLE' &&
        rateLimitedLookup.notice.includes('rate limit'),
        'VirusTotal rate limits return an unavailable result without failing analysis'
      );

      let mockedUrlLookups = 0;
      axios.get = async () => {
        mockedUrlLookups++;
        return {
          data: {
            data: {
              attributes: {
                last_analysis_stats: { malicious: 0, suspicious: 0, harmless: 3 }
              }
            }
          }
        };
      };
      const boundedLookups = await ThreatIntelService.queryExternalIntel(
        'unused-email-hash',
        [],
        Array.from({ length: 6 }, (_, index) => ({
          url: `https://example.test/${index}`,
          normalized_url: `https://example.test/${index}`
        }))
      );
      assert(
        mockedUrlLookups === 5 &&
        boundedLookups.url_reputation.status === 'PARTIAL' &&
        boundedLookups.url_reputation.results.length === 6 &&
        boundedLookups.url_reputation.results[5].status === 'NOT_CHECKED',
        'VirusTotal URL lookups are bounded and explicitly mark skipped URLs'
      );
    } finally {
      axios.get = originalAxiosGet;
      if (savedVirusTotalKey === undefined) delete process.env.VIRUSTOTAL_API_KEY;
      else process.env.VIRUSTOTAL_API_KEY = savedVirusTotalKey;
    }

    // 6. Email Submission by Regular User
    const sampleEmail = `From: "PayPal Security" <security@paypal-verification-alert.com>
To: victim@company.com
Subject: URGENT: Immediate Account Suspension Notice
Received: from attacker.net ([203.0.113.5]) by mail.company.com; Wed, 21 Oct 2026 12:00:00 +0000
Received-SPF: fail
Reply-To: phisher@paypa1-fake.com
Content-Type: text/plain

Your account is suspended within 24 hours. Click: http://203.0.113.5/login to restore access.`;

    const analyzeResA = await axios.post('http://127.0.0.1:5000/api/analyses/raw', {
      raw_email: sampleEmail,
      filename: 'userA_phish_test.eml'
    }, authHeadersA);
    const analysisA = analyzeResA.data.analysis;
    assert(analyzeResA.status === 201 && analysisA && analysisA._id, 'Regular User Email Ingestion & Analysis');

    const userDashboardA = await axios.get('http://127.0.0.1:5000/api/dashboard/stats', authHeadersA);
    assert(
      userDashboardA.data.metrics.totalAnalyzed === 1,
      'Regular-user dashboard counts only records owned by the signed-in user'
    );

    const historyResA = await axios.get(
      `http://127.0.0.1:5000/api/analyses?search=${encodeURIComponent(analysisA.metadata.sha256)}`,
      authHeadersA
    );
    const detailResA = await axios.get(`http://127.0.0.1:5000/api/analyses/${analysisA._id}`, authHeadersA);
    const dashboardRecordA = userDashboardA.data.recentAnalyses.find((item) => item._id === analysisA._id);
    const historyRecordA = historyResA.data.analyses.find((item) => item._id === analysisA._id);
    const detailRecordA = detailResA.data.analysis;
    const identityFor = (record) => [
      record.metadata.subject,
      record.threat_analysis.threat_score,
      record.threat_analysis.severity,
      record.metadata.sha256
    ].join('|');
    assert(
      dashboardRecordA && historyRecordA && identityFor(dashboardRecordA) === identityFor(detailRecordA) &&
      identityFor(historyRecordA) === identityFor(detailRecordA),
      'History, details, and dashboard preserve the same subject, score, severity, and SHA-256 for one analysis ID'
    );
    const persistedUrl = detailRecordA.urls.find((item) => item.url.includes('203.0.113.5'));
    const hasExplicitReputationStatus = persistedUrl &&
      (persistedUrl.external_reputation.status === 'COMPLETED'
        ? persistedUrl.external_reputation.checked === true
        : ['NOT_CHECKED', 'UNAVAILABLE', 'UNCONFIGURED'].includes(persistedUrl.external_reputation.status));
    assert(
      persistedUrl &&
      persistedUrl.hostname === '203.0.113.5' &&
      persistedUrl.protocol === 'http' &&
      persistedUrl.domain === '203.0.113.5' &&
      hasExplicitReputationStatus &&
      detailRecordA.external_intel.url_reputation.results.some((item) =>
        item.normalized_url === persistedUrl.normalized_url
      ),
      'Extracted URL structure and its explicit external reputation result are persisted'
    );
    assert(
      analysisA.threat_analysis.findings.some((finding) =>
        finding.signal.includes('Display-Name Impersonation') &&
        finding.evidence.includes('paypal-verification-alert.com')
      ),
      'Spoofing sample explains the sender display-name/domain mismatch with source evidence'
    );
    assert(
      analysisA.metadata.input_type === 'rfc5322_email' &&
      analysisA.metadata.reply_to_relationship === 'differs_from',
      'Parsed RFC 5322 input type and Reply-To relationship survive MongoDB persistence'
    );

    const sbiTestEmail = `From: security@mailer.example
To: customer@example.org
Date: Wed, 21 Oct 2026 12:00:00 +0000
Message-ID: <sbi-regression-${Date.now()}@example.org>
Subject: SBI Urgent account suspension
Content-Type: text/plain; charset=utf-8

SBI account notice: Verify your credentials immediately to restore access.`;
    const sbiAnalysis = (await axios.post('http://127.0.0.1:5000/api/analyses/raw', {
      raw_email: sbiTestEmail,
      filename: 'sbi-regression.eml'
    }, authHeadersA)).data.analysis;
    assert(
      sbiAnalysis.threat_analysis.threat_score === 33 && sbiAnalysis.threat_analysis.severity === 'MEDIUM' &&
      sbiAnalysis.threat_analysis.recommendations.some((item) => item.includes("bank's independently obtained official website")) &&
      sbiAnalysis.threat_analysis.recommendations.some((item) => item.includes('If credentials were already entered')),
      'SBI urgency and credential evidence stays 33/MEDIUM and produces banking-specific remediation'
    );

    const universityTestEmail = `From: "University Registrar" <registrar@university.example>
To: student@example.org
Date: Wed, 21 Oct 2026 14:15:20 +0000
Message-ID: <university-regression-${Date.now()}@university.example>
Subject: Fall orientation information
Content-Type: text/plain; charset=utf-8

Orientation begins next month. Please review the campus schedule.`;
    const universityAnalysis = (await axios.post('http://127.0.0.1:5000/api/analyses/raw', {
      raw_email: universityTestEmail,
      filename: 'university-regression.eml'
    }, authHeadersA)).data.analysis;
    assert(
      universityAnalysis.threat_analysis.threat_score === 0 &&
      universityAnalysis.threat_analysis.severity === 'SAFE' &&
      universityAnalysis.metadata.sender_name === 'University Registrar' &&
      universityAnalysis.metadata.sender_email === 'registrar@university.example',
      'Legitimate university announcement remains SAFE and preserves split sender metadata'
    );
    const universityPdf = await axios.get(
      `http://127.0.0.1:5000/api/reports/${universityAnalysis._id}/pdf`,
      { ...authHeadersA, responseType: 'arraybuffer' }
    );
    const universityPdfText = extractPdfText(universityPdf.data);
    assert(
      Buffer.from(universityPdf.data).slice(0, 4).toString() === '%PDF' &&
      universityPdfText.includes('Threat Score: 0/100 [SAFE]') &&
      universityPdfText.includes(universityAnalysis.metadata.subject) &&
      universityPdfText.includes(universityAnalysis.metadata.sha256),
      'Legitimate analysis PDF preserves the same SAFE score, subject, and SHA-256'
    );
    const syntheticSbiEmail = `From: "SBI Security Team" <security@account-alerts.example>
To: customer@example.org
Subject: Urgent SBI account suspension

Your account will be suspended. Verify your credentials immediately.`;
    const syntheticSbiAnalysis = (await axios.post('http://127.0.0.1:5000/api/analyses/raw', {
      raw_email: syntheticSbiEmail,
      filename: 'synthetic-sbi-regression.eml'
    }, authHeadersA)).data.analysis;
    assert(
      syntheticSbiAnalysis.threat_analysis.threat_score === 48 &&
      syntheticSbiAnalysis.threat_analysis.severity === 'HIGH' &&
      syntheticSbiAnalysis.threat_analysis.findings.filter((finding) => finding.points > 0).length === 3 &&
      syntheticSbiAnalysis.threat_analysis.scoring_weights.machine_learning === 0 &&
      syntheticSbiAnalysis.threat_analysis.recommendations.some((item) => item.includes('Do not submit passwords')),
      'Synthetic SBI phishing remains 48/HIGH with explainable deterministic points and separate ML advice'
    );

    const noAuthEmail = `From: registrar@university.example
To: student@example.org
Subject: Campus schedule update

The campus schedule is available for review.`;
    const noAuthAnalysis = (await axios.post('http://127.0.0.1:5000/api/analyses/raw', {
      raw_email: noAuthEmail,
      filename: 'missing-auth-regression.eml'
    }, authHeadersA)).data.analysis;
    assert(
      noAuthAnalysis.threat_analysis.threat_score === 0 &&
      noAuthAnalysis.threat_analysis.severity === 'SAFE' &&
      ['spf', 'dkim', 'dmarc'].every((protocol) =>
        noAuthAnalysis.auth_headers.reported_status[protocol] === 'NOT EVALUATED'
      ) &&
      !noAuthAnalysis.threat_analysis.findings.some((finding) => /failure|failed/i.test(finding.signal)),
      'Missing authentication headers remain NOT EVALUATED and do not create failure findings'
    );

    const multipleReceivedEmail = `From: sender@example.test
To: recipient@example.org
Subject: Multiple Received header regression
Received: from newest.example ([2001:db8::2]) by mx.example.test; Wed, 21 Oct 2026 14:02:00 +0000
Received: from relay.example ([10.20.30.40]) by newest.example; Wed, 21 Oct 2026 14:01:00 +0000

Routine route-order test.`;
    const multipleReceivedAnalysis = (await axios.post('http://127.0.0.1:5000/api/analyses/raw', {
      raw_email: multipleReceivedEmail,
      filename: 'received-order-regression.eml'
    }, authHeadersA)).data.analysis;
    assert(
      multipleReceivedAnalysis.received_hops.length === 2 &&
      multipleReceivedAnalysis.received_hops[0].from === 'relay.example' &&
      multipleReceivedAnalysis.received_hops[1].from === 'newest.example' &&
      multipleReceivedAnalysis.received_hops.every((hop) =>
        hop.ip_analysis.is_public === false && hop.ip_analysis.geolocation === null
      ),
      'Multiple Received headers are chronological and non-public IPs are not geolocated'
    );
    await axios.delete(`http://127.0.0.1:5000/api/analyses/${sbiAnalysis._id}`, authHeadersA);
    await axios.delete(`http://127.0.0.1:5000/api/analyses/${universityAnalysis._id}`, authHeadersA);
    await axios.delete(`http://127.0.0.1:5000/api/analyses/${syntheticSbiAnalysis._id}`, authHeadersA);
    await axios.delete(`http://127.0.0.1:5000/api/analyses/${noAuthAnalysis._id}`, authHeadersA);
    await axios.delete(`http://127.0.0.1:5000/api/analyses/${multipleReceivedAnalysis._id}`, authHeadersA);

    // 7. Threat Scoring Calibration
    assert(
      analysisA.threat_analysis.threat_score >= 80 &&
      analysisA.threat_analysis.severity === 'CRITICAL' &&
      analysisA.threat_analysis.findings.length >= 3,
      `Explainable Threat Scoring: Score ${analysisA.threat_analysis.threat_score}/100 [${analysisA.threat_analysis.severity}]`
    );

    // 8. Recomputed SHA-256 Cryptographic Integrity (ISO/IEC 27037)
    const hashRes = await axios.get(`http://127.0.0.1:5000/api/analyses/${analysisA._id}/verify-hash`, authHeadersA);
    assert(
      hashRes.status === 200 && hashRes.data.verified === true && hashRes.data.status === 'HASH_MATCH',
      'Cryptographic Evidence Hash Recomputed & Verified against Stored Payload (ISO/IEC 27037)'
    );

    await mongoose.connect(process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/email_forensics_db');
    await mongoose.connection.collection('analyses').updateOne(
      { _id: new mongoose.Types.ObjectId(analysisA._id) },
      { $unset: { rawEmailContent: '' } }
    );
    const unavailableHash = await axios.get(
      `http://127.0.0.1:5000/api/analyses/${analysisA._id}/verify-hash`,
      authHeadersA
    );
    assert(
      unavailableHash.data.verified === false && unavailableHash.data.status === 'EVIDENCE_UNAVAILABLE',
      'Legacy records without original bytes are not reported as hash-verified'
    );
    await mongoose.connection.collection('analyses').updateOne(
      { _id: new mongoose.Types.ObjectId(analysisA._id) },
      { $set: { rawEmailContent: Buffer.from(sampleEmail, 'utf8') } }
    );

    const fileBytes = Buffer.concat([
      Buffer.from('From: sender@example.test\r\nSubject: Byte preservation check\r\n\r\nOriginal body '),
      Buffer.from([0xff])
    ]);
    const uploadForm = new FormData();
    uploadForm.append('file', fileBytes, { filename: 'byte-preservation.eml', contentType: 'message/rfc822' });
    const uploadResponse = await axios.post(
      'http://127.0.0.1:5000/api/analyses/upload',
      uploadForm,
      {
        headers: {
          ...uploadForm.getHeaders(),
          Authorization: `Bearer ${userTokenA}`
        }
      }
    );
    const uploadedAnalysis = uploadResponse.data.analysis;
    const uploadedHashCheck = await axios.get(
      `http://127.0.0.1:5000/api/analyses/${uploadedAnalysis._id}/verify-hash`,
      authHeadersA
    );
    assert(
      uploadedHashCheck.data.verified === true &&
      uploadedHashCheck.data.recomputedSha256 === uploadedAnalysis.metadata.sha256,
      'Uploaded email evidence preserves original non-UTF-8 bytes for SHA-256 verification'
    );
    await axios.delete(`http://127.0.0.1:5000/api/analyses/${uploadedAnalysis._id}`, authHeadersA);

    // 9. IDOR / Data Isolation Test (Register User B, attempt to view User A's scan)
    const testUserBEmail = `otheruser_${Date.now()}@corporate.org`;
    const regResB = await axios.post('http://127.0.0.1:5000/api/auth/register', {
      name: 'Other Employee',
      email: testUserBEmail,
      password: 'OtherPassword@2026'
    });
    const userTokenB = regResB.data.token;
    let authHeadersB = { headers: { Authorization: `Bearer ${userTokenB}` } };
    const userDashboardB = await axios.get('http://127.0.0.1:5000/api/dashboard/stats', authHeadersB);
    assert(
      userDashboardB.data.metrics.totalAnalyzed === 0,
      'Regular-user dashboard excludes another account’s analysis records'
    );

    let systemHealthDenied = false;
    try {
      await axios.get('http://127.0.0.1:5000/api/admin/system-health', authHeadersB);
    } catch (err) {
      systemHealthDenied = err.response?.status === 403;
    }
    assert(systemHealthDenied, 'Regular users cannot access administrator system-health telemetry');

    let idorBlocked = false;
    try {
      await axios.get(`http://127.0.0.1:5000/api/analyses/${analysisA._id}`, authHeadersB);
    } catch (err) {
      idorBlocked = err.response?.status === 403;
    }
    assert(idorBlocked, 'IDOR / BOLA Protection: User B is forbidden (403) from accessing User A\'s private analysis');

    let idorAiBlocked = false;
    try {
      await axios.post('http://127.0.0.1:5000/api/ai/ask', {
        analysisId: analysisA._id,
        query: 'Summarize this analysis'
      }, authHeadersB);
    } catch (err) {
      idorAiBlocked = err.response?.status === 403;
    }
    assert(idorAiBlocked, 'AI investigation is forbidden from exposing another user\'s analysis');

    // 10. IDOR Report Download Protection
    let idorReportBlocked = false;
    try {
      await axios.get(`http://127.0.0.1:5000/api/reports/${analysisA._id}/pdf`, authHeadersB);
    } catch (err) {
      idorReportBlocked = err.response?.status === 403;
    }
    assert(idorReportBlocked, 'IDOR Report Protection: User B is forbidden (403) from downloading User A\'s PDF report');

    const userPasswordChange = await axios.post(
      'http://127.0.0.1:5000/api/auth/change-password',
      { currentPassword: 'OtherPassword@2026', newPassword: 'OtherNewPassword@2026' },
      authHeadersB
    );
    let oldUserSessionRejected = false;
    try {
      await axios.get('http://127.0.0.1:5000/api/auth/me', authHeadersB);
    } catch (err) {
      oldUserSessionRejected = err.response?.status === 401;
    }
    authHeadersB = {
      headers: { Authorization: `Bearer ${userPasswordChange.data.token}` }
    };
    const updatedUserProfile = await axios.get('http://127.0.0.1:5000/api/auth/me', authHeadersB);
    assert(
      userPasswordChange.status === 200 &&
      oldUserSessionRejected &&
      updatedUserProfile.data.user.role === 'user',
      'Regular users can change passwords and only the replacement session remains valid'
    );

    let queryTokenRejected = false;
    try {
      await axios.get(
        `http://127.0.0.1:5000/api/reports/${analysisA._id}/pdf?token=${encodeURIComponent(authenticatedAdminRes.data.token)}`
      );
    } catch (err) {
      queryTokenRejected = err.response?.status === 401;
    }
    assert(queryTokenRejected, 'PDF reports reject reusable JWTs supplied in query parameters');

    let invalidPdfTokenRejected = false;
    try {
      await axios.get(`http://127.0.0.1:5000/api/reports/${analysisA._id}/pdf`, {
        headers: { Authorization: 'Bearer invalid-test-token' }
      });
    } catch (err) {
      invalidPdfTokenRejected = err.response?.status === 403;
    }
    assert(invalidPdfTokenRejected, 'PDF reports reject invalid bearer tokens');

    // 11. Case RBAC Negative Test: Regular User cannot create cases
    let caseCreationBlocked = false;
    try {
      await axios.post('http://127.0.0.1:5000/api/cases', {
        title: 'Unauthorized User Case',
        severity: 'HIGH'
      }, authHeadersA);
    } catch (err) {
      caseCreationBlocked = err.response?.status === 403;
    }
    assert(caseCreationBlocked, 'Case RBAC Enforcement: Regular users are forbidden (403) from initializing cases');

    let ipIntelBlocked = false;
    try {
      await axios.post('http://127.0.0.1:5000/api/intel/ip', { ip: '127.0.0.1' }, authHeadersA);
    } catch (err) {
      ipIntelBlocked = err.response?.status === 403;
    }
    assert(ipIntelBlocked, 'Analyst-only IP intelligence access is denied to regular users');

    let correlationBlocked = false;
    try {
      await axios.get('http://127.0.0.1:5000/api/intel/correlation-graph', authHeadersA);
    } catch (err) {
      correlationBlocked = err.response?.status === 403;
    }
    assert(correlationBlocked, 'Analyst-only correlation graph access is denied to regular users');

    // 12. Analyst Case Creation & Investigation Note Appending
    const caseRes = await axios.post('http://127.0.0.1:5000/api/cases', {
      title: 'Active SOC Case: PayPal Credential Harvester',
      description: 'Escalated by SOC lead analyst for triage',
      severity: 'CRITICAL',
      analysisId: analysisA._id
    }, adminAuthHeaders);
    const createdCase = caseRes.data.case;
    assert(caseRes.status === 201 && createdCase.caseId.startsWith('CASE-'), `Forensic Case Initialized (${createdCase.caseId})`);
    assert(
      createdCase.evidenceItems.length === 1 && createdCase.evidenceItems[0].verified === true,
      'Case evidence is marked verified only after recomputing the original email digest'
    );

    const caseDetails = await axios.get(`http://127.0.0.1:5000/api/cases/${createdCase._id}`, adminAuthHeaders);
    assert(
      caseDetails.data.case.evidenceItems[0].verified === true,
      'Case details recheck evidence against currently stored email bytes'
    );
    const caseAnalysis = caseDetails.data.case.associatedAnalyses[0];
    assert(
      caseDetails.data.case.severity === analysisA.threat_analysis.severity &&
      caseAnalysis.metadata.subject === analysisA.metadata.subject &&
      caseAnalysis.threat_analysis.threat_score === analysisA.threat_analysis.threat_score &&
      caseAnalysis.metadata.sha256 === analysisA.metadata.sha256,
      'Case workspace links back to the same analysis identity and score-derived classification'
    );
    const noteRes = await axios.post(`http://127.0.0.1:5000/api/cases/${createdCase._id}/notes`, {
      text: 'Lead Analyst appended IoC note: Review the observed network hop and verify its current geolocation independently.'
    }, adminAuthHeaders);
    assert(noteRes.status === 201 && noteRes.data.case.notes.length >= 1, 'Analyst Case Note Appended to NIST Timeline');

    // 13. Admin User Management Endpoint
    const usersListRes = await axios.get('http://127.0.0.1:5000/api/admin/users', adminAuthHeaders);
    assert(usersListRes.status === 200 && Array.isArray(usersListRes.data.users), `Admin User Management API (Retrieved ${usersListRes.data.users.length} accounts)`);

    let regularUserResetDenied = false;
    try {
      await axios.post(
        `http://127.0.0.1:5000/api/admin/users/${regResB.data.user.id}/password-reset`,
        {},
        authHeadersA
      );
    } catch (err) {
      regularUserResetDenied = err.response?.status === 403;
    }
    assert(regularUserResetDenied, 'Regular users cannot generate administrative password reset links');

    const adminSelfReset = await axios.post(
      `http://127.0.0.1:5000/api/admin/users/${authenticatedAdminRes.data.user.id}/password-reset`,
      {},
      adminAuthHeaders
    ).catch((err) => err.response);
    assert(
      adminSelfReset?.status === 400,
      'Administrators must use the authenticated password-change flow for their own accounts'
    );

    const issuedReset = await axios.post(
      `http://127.0.0.1:5000/api/admin/users/${regResB.data.user.id}/password-reset`,
      {},
      adminAuthHeaders
    );
    const resetToken = new URL(issuedReset.data.resetUrl).hash
      .replace(/^#/, '')
      .split('token=')[1];
    assert(
      issuedReset.status === 201 &&
      Boolean(resetToken) &&
      new Date(issuedReset.data.expiresAt).getTime() > Date.now(),
      'Administrator can generate a short-lived reset link for another active account'
    );
    let sessionInvalidatedOnAdminReset = false;
    try {
      await axios.get('http://127.0.0.1:5000/api/auth/me', authHeadersB);
    } catch (err) {
      sessionInvalidatedOnAdminReset = err.response?.status === 401;
    }
    assert(
      sessionInvalidatedOnAdminReset,
      'Generating an administrator reset link invalidates the target account’s existing sessions'
    );

    const resetCompleted = await axios.post('http://127.0.0.1:5000/api/auth/reset-password', {
      token: resetToken,
      newPassword: 'OtherResetPassword@2026'
    });
    const oldPasswordLogin = await axios.post('http://127.0.0.1:5000/api/auth/login', {
      email: testUserBEmail,
      password: 'OtherNewPassword@2026'
    }).catch((err) => err.response);
    const resetPasswordLogin = await axios.post('http://127.0.0.1:5000/api/auth/login', {
      email: testUserBEmail,
      password: 'OtherResetPassword@2026'
    });
    const reusedReset = await axios.post('http://127.0.0.1:5000/api/auth/reset-password', {
      token: resetToken,
      newPassword: 'AnotherResetPassword@2026'
    }).catch((err) => err.response);
    assert(
      resetCompleted.status === 200 &&
      oldPasswordLogin?.status === 401 &&
      resetPasswordLogin.status === 200 &&
      reusedReset?.status === 400,
      'One-time admin reset link changes the password, rejects the old password, and cannot be reused'
    );

    let regularUserAdminAccessDenied = false;
    try {
      await axios.get('http://127.0.0.1:5000/api/admin/users', authHeadersA);
    } catch (err) {
      regularUserAdminAccessDenied = err.response?.status === 403;
    }
    assert(regularUserAdminAccessDenied, 'Regular users cannot access administrator user-management data');

    let invalidRoleRejected = false;
    try {
      await axios.patch(
        `http://127.0.0.1:5000/api/admin/users/${regResB.data.user.id}/role`,
        { role: 'superadmin' },
        adminAuthHeaders
      );
    } catch (err) {
      invalidRoleRejected = err.response?.status === 400;
    }
    assert(invalidRoleRejected, 'Administrator role updates reject unknown role values instead of silently succeeding');

    // 14. Immutable Audit Logs Retrieval
    const auditRes = await axios.get('http://127.0.0.1:5000/api/admin/audit-logs', adminAuthHeaders);
    assert(auditRes.status === 200 && auditRes.data.logs.length > 0, `NIST SP 800-86 Audit Ledger (${auditRes.data.logs.length} logged events)`);

    // 15. Threat Correlation Graph
    const graphRes = await axios.get('http://127.0.0.1:5000/api/intel/correlation-graph', adminAuthHeaders);
    assert(graphRes.status === 200 && graphRes.data.nodes.length > 0, `Threat Correlation Graph (${graphRes.data.nodes.length} nodes, ${graphRes.data.links.length} edges)`);

    // 16. Official PDF Forensic Report Stream
    const pdfRes = await axios.get(`http://127.0.0.1:5000/api/reports/${analysisA._id}/pdf`, {
      ...authHeadersA,
      responseType: 'arraybuffer'
    });
    const isPdf = Buffer.from(pdfRes.data).slice(0, 4).toString() === '%PDF';
    const pdfText = extractPdfText(pdfRes.data);
    assert(
      pdfRes.status === 200 && isPdf &&
      pdfText.includes(`Threat Score: ${analysisA.threat_analysis.threat_score}/100 [${analysisA.threat_analysis.severity}]`) &&
      pdfText.includes(analysisA.metadata.subject) &&
      pdfText.includes(analysisA.metadata.sha256),
      `Official PDF preserves the analysis score, severity, subject, and SHA-256 (%PDF binary, ${pdfRes.data.length} bytes)`
    );
    assert(
      pdfText.includes(`SPF result: ${analysisA.auth_headers.reported_status.spf}`) &&
      pdfText.includes('Source: Received-SPF') &&
      pdfText.includes('DKIM result: NOT EVALUATED') &&
      pdfText.includes('DMARC result: NOT EVALUATED'),
      'Official PDF includes separate authentication statuses and evidence sources'
    );
    assert(
      pdfText.includes('Exact category points:') &&
      pdfText.includes('Sum of listed finding points:') &&
      pdfText.includes('Deterministic point total before cap:'),
      'Official PDF includes the exact category and capped-score breakdown'
    );
    assert(
      pdfText.includes('Received header evidence:') &&
      pdfText.includes('Protocol: http; hostname: 203.0.113.5; domain: 203.0.113.5') &&
      (pdfText.includes('VirusTotal report:') || pdfText.includes('External URL reputation:')),
      'Official PDF includes all URL reputation findings and Received routing evidence'
    );
    assert(
      pdfText.includes('1. EXECUTIVE THREAT SUMMARY') &&
      pdfText.includes('2. EMAIL HEADER ANALYSIS') &&
      pdfText.includes('3. AUTHENTICATION ANALYSIS') &&
      pdfText.includes('4. URL AND DOMAIN INTELLIGENCE') &&
      pdfText.includes('5. ATTACHMENT ANALYSIS') &&
      pdfText.includes('6. PHISHING INDICATORS') &&
      pdfText.includes('7. AI / ML ANALYSIS') &&
      pdfText.includes('8. FALSE POSITIVE ASSESSMENT') &&
      pdfText.includes('9. RECOMMENDED SECURITY ACTIONS') &&
      pdfText.includes('10. FORENSIC INTEGRITY'),
      'Official PDF contains all 10 forensic report sections'
    );

    // 16b. Refresh Token Persistence & Rotation + Logout Revocation
    const extLoginRes = await axios.post('http://127.0.0.1:5000/api/auth/login', {
      email: testUserBEmail,
      password: 'OtherResetPassword@2026',
      clientType: 'extension'
    });
    assert(
      extLoginRes.status === 200 &&
      typeof extLoginRes.data.refreshToken === 'string' &&
      extLoginRes.data.refreshToken.length === 96,
      'Login issues a 96-hex persistent refresh token alongside JWT'
    );
    const refreshedRes = await axios.post('http://127.0.0.1:5000/api/auth/refresh', {
      refreshToken: extLoginRes.data.refreshToken
    });
    assert(
      refreshedRes.status === 200 &&
      typeof refreshedRes.data.token === 'string' &&
      typeof refreshedRes.data.refreshToken === 'string' &&
      refreshedRes.data.refreshToken !== extLoginRes.data.refreshToken,
      'Refresh endpoint rotates refresh token and issues a new access token'
    );
    const reusedOldRefresh = await axios.post('http://127.0.0.1:5000/api/auth/refresh', {
      refreshToken: extLoginRes.data.refreshToken
    }).catch((err) => err.response);
    assert(
      reusedOldRefresh?.status === 401,
      'Rotated refresh token cannot be reused'
    );
    const logoutRes = await axios.post('http://127.0.0.1:5000/api/auth/logout', {
      refreshToken: refreshedRes.data.refreshToken
    });
    const refreshAfterLogout = await axios.post('http://127.0.0.1:5000/api/auth/refresh', {
      refreshToken: refreshedRes.data.refreshToken
    }).catch((err) => err.response);
    assert(
      logoutRes.status === 200 && refreshAfterLogout?.status === 401,
      'Logout revokes refresh token and prevents further session refresh'
    );

    // 17. Grounded AI Forensic Copilot Response
    const aiRes = await axios.post('http://127.0.0.1:5000/api/ai/ask', {
      analysisId: analysisA._id,
      query: 'What threat signals caused this message to receive a critical risk score?'
    }, authHeadersA);
    assert(aiRes.status === 200 && aiRes.data.paragraphs.length > 0, 'Grounded AI Forensic Copilot Evidence Query');

    // 19. SSRF Defense: Private & Loopback IP Filtering
    const ssrfRes = await axios.post('http://127.0.0.1:5000/api/intel/ip', { ip: '127.0.0.1' }, adminAuthHeaders);
    assert(
      ssrfRes.status === 200 &&
      ssrfRes.data.is_public === false &&
      ssrfRes.data.is_loopback === true &&
      ssrfRes.data.geolocation === null,
      'SSRF Defense: Loopback/Private IP (127.0.0.1) safely intercepted and non-routable'
    );

    // 20. User Deletion of Eligible Scan Record
    const delRes = await axios.delete(`http://127.0.0.1:5000/api/analyses/${analysisA._id}`, authHeadersA);
    assert(delRes.status === 200, 'User Scan Record Deletion with Ownership Verification');

    console.log(`\n================================================================`);
    console.log(`VERIFICATION SUMMARY: ${passed}/${total} TESTS PASSED, ${failed} FAILED`);
    console.log(`================================================================`);
    if (failed > 0) process.exitCode = 1;
  } catch (err) {
    console.error('Test execution error:', err.response?.data || err.message);
    process.exitCode = 1;
  }
}

runTestSuite().finally(() => mongoose.disconnect());
