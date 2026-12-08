import mongoose, { Document, Schema } from 'mongoose';

export interface ICase extends Document {
  caseId: string;
  title: string;
  description: string;
  severity: 'SAFE' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  status: 'Open' | 'Investigating' | 'Awaiting Review' | 'Resolved' | 'Closed';
  assignedAnalyst: string;
  createdBy: mongoose.Types.ObjectId;
  associatedAnalyses: mongoose.Types.ObjectId[];
  notes: Array<{
    noteId: string;
    author: string;
    text: string;
    createdAt: Date;
  }>;
  evidenceItems: Array<{
    evidenceId: string;
    name: string;
    type: 'raw_email' | 'attachment' | 'header_log' | 'pcap' | 'screenshot';
    sha256: string;
    verified: boolean;
    addedAt: Date;
  }>;
  timeline: Array<{
    eventId: string;
    type: string;
    description: string;
    user: string;
    timestamp: Date;
  }>;
  createdAt: Date;
  updatedAt: Date;
}

const CaseSchema = new Schema<ICase>(
  {
    caseId: { type: String, required: true, unique: true, index: true },
    title: { type: String, required: true },
    description: { type: String, default: '' },
    severity: { type: String, enum: ['SAFE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'], default: 'MEDIUM' },
    status: { 
      type: String, 
      enum: ['Open', 'Investigating', 'Awaiting Review', 'Resolved', 'Closed'], 
      default: 'Open',
      index: true
    },
    assignedAnalyst: { type: String, default: 'Security Analyst' },
    createdBy: { type: Schema.Types.ObjectId, ref: 'User', required: true },
    associatedAnalyses: [{ type: Schema.Types.ObjectId, ref: 'Analysis' }],
    notes: [
      {
        noteId: { type: String, required: true },
        author: { type: String, required: true },
        text: { type: String, required: true },
        createdAt: { type: Date, default: Date.now }
      }
    ],
    evidenceItems: [
      {
        evidenceId: { type: String, required: true },
        name: { type: String, required: true },
        type: { type: String, required: true },
        sha256: { type: String, required: true },
        verified: { type: Boolean, default: false },
        addedAt: { type: Date, default: Date.now }
      }
    ],
    timeline: [
      {
        eventId: { type: String, required: true },
        type: { type: String, required: true },
        description: { type: String, required: true },
        user: { type: String, required: true },
        timestamp: { type: Date, default: Date.now }
      }
    ]
  },
  { timestamps: true }
);

export const Case = mongoose.model<ICase>('Case', CaseSchema);
