import mongoose, { Document, Schema } from 'mongoose';

export type UserRole = 'user' | 'analyst' | 'admin' | 'investigator';

export interface IUser extends Document {
  name: string;
  email: string;
  passwordHash: string;
  role: UserRole;
  organization: string;
  isActive: boolean;
  mustChangePassword: boolean;
  authVersion: number;
  createdAt: Date;
  updatedAt: Date;
}

const UserSchema = new Schema<IUser>(
  {
    name: { type: String, required: true, trim: true },
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
    passwordHash: { type: String, required: true },
    role: { type: String, enum: ['user', 'analyst', 'admin', 'investigator'], default: 'user' },
    organization: { type: String, default: 'Security Operations Center', trim: true },
    isActive: { type: Boolean, default: true },
    mustChangePassword: { type: Boolean, default: false },
    authVersion: { type: Number, default: 0, min: 0 }
  },
  { timestamps: true }
);

export const User = mongoose.model<IUser>('User', UserSchema);
