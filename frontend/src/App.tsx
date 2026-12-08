import React from 'react';
import { BrowserRouter, Routes, Route, Navigate, useLocation } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuthProvider, useAuth } from './context/AuthContext';
import { AppLayout } from './components/layout/AppLayout';

import { LoginPage } from './pages/LoginPage';
import { DashboardPage } from './pages/DashboardPage';
import { SubmitEmailPage } from './pages/SubmitEmailPage';
import { AnalysesListPage } from './pages/AnalysesListPage';
import { AnalysisDetailPage } from './pages/AnalysisDetailPage';
import { HeaderForensicsPage } from './pages/HeaderForensicsPage';
import { UrlIntelPage } from './pages/UrlIntelPage';
import { NetworkIntelPage } from './pages/NetworkIntelPage';
import { CaseManagementPage } from './pages/CaseManagementPage';
import { CaseDetailPage } from './pages/CaseDetailPage';
import { CorrelationGraphPage } from './pages/CorrelationGraphPage';
import { ReportsPage } from './pages/ReportsPage';
import { SettingsPage } from './pages/SettingsPage';
import { AdminPage } from './pages/AdminPage';
import { WalkthroughPlayerPage } from './pages/WalkthroughPlayerPage';
import { AlertsPage } from './pages/AlertsPage';
import { AssistantPage } from './pages/AssistantPage';
import { SafetyGuidePage } from './pages/SafetyGuidePage';
import { PasswordChangePage } from './pages/PasswordChangePage';
import { ForgotPasswordPage } from './pages/ForgotPasswordPage';
import { ResetPasswordPage } from './pages/ResetPasswordPage';

const queryClient = new QueryClient();

// Protected Route wrapper that redirects to /login if not authenticated
const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { isAuthenticated, isLoading, user } = useAuth();
  const location = useLocation();

  if (isLoading) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-50">
        <div className="w-8 h-8 border-2 border-blue-600 border-t-transparent rounded-full animate-spin" />
      </div>
    );
  }

  if (!isAuthenticated) {
    return <Navigate to="/login" replace />;
  }

  if (user?.mustChangePassword && location.pathname !== '/change-password') {
    return <Navigate to="/change-password" replace />;
  }

  return <>{children}</>;
};

const AnalystRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user } = useAuth();

  if (user?.role?.toLowerCase() === 'user') {
    return <Navigate to="/" replace />;
  }

  return <>{children}</>;
};

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <BrowserRouter>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route path="/forgot-password" element={<ForgotPasswordPage />} />
            <Route path="/reset-password" element={<ResetPasswordPage />} />
            <Route
              path="/change-password"
              element={
                <ProtectedRoute>
                  <PasswordChangePage />
                </ProtectedRoute>
              }
            />

            <Route
              path="/"
              element={
                <ProtectedRoute>
                  <AppLayout />
                </ProtectedRoute>
              }
            >
              <Route index element={<DashboardPage />} />
              <Route path="walkthrough" element={<WalkthroughPlayerPage />} />
              <Route path="alerts" element={<AlertsPage />} />
              <Route path="assistant" element={<AssistantPage />} />
              <Route path="safety-guide" element={<SafetyGuidePage />} />
              <Route path="submit" element={<SubmitEmailPage />} />
              <Route path="analyses" element={<AnalysesListPage />} />
              <Route path="analysis/:id" element={<AnalysisDetailPage />} />
              <Route path="headers" element={<AnalystRoute><HeaderForensicsPage /></AnalystRoute>} />
              <Route path="intel" element={<AnalystRoute><UrlIntelPage /></AnalystRoute>} />
              <Route path="network" element={<AnalystRoute><NetworkIntelPage /></AnalystRoute>} />
              <Route path="cases" element={<AnalystRoute><CaseManagementPage /></AnalystRoute>} />
              <Route path="cases/:id" element={<AnalystRoute><CaseDetailPage /></AnalystRoute>} />
              <Route path="correlation" element={<AnalystRoute><CorrelationGraphPage /></AnalystRoute>} />
              <Route path="reports" element={<ReportsPage />} />
              <Route path="settings" element={<SettingsPage />} />
              <Route path="admin" element={<AnalystRoute><AdminPage /></AnalystRoute>} />
            </Route>

            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </BrowserRouter>
      </AuthProvider>
    </QueryClientProvider>
  );
}

export default App;
