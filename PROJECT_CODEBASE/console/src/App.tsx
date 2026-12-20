import React from 'react';
import { BrowserRouter, Navigate, Route, Routes, useLocation, useParams } from 'react-router-dom';
import { AppShell } from './components/AppShell';
import { AuthProvider, useAuth } from './context/AuthContext';
import { ObservabilityProvider } from './context/ObservabilityContext';
import { AiIntelligencePage } from './pages/AiIntelligencePage';
import { AiInvestigationPage } from './pages/AiInvestigationPage';
import { ApplicationsPage } from './pages/ApplicationsPage';
import { CapacityPage } from './pages/CapacityPage';
import { EvaluationPage } from './pages/EvaluationPage';
import { IncidentsPage } from './pages/IncidentsPage';
import { IncidentWorkspacePage } from './pages/IncidentWorkspacePage';
import { InfrastructurePage } from './pages/InfrastructurePage';
import { KnowledgeBasePage } from './pages/KnowledgeBasePage';
import { LoginPage } from './pages/LoginPage';
import { LogsPage } from './pages/LogsPage';
import { MetricsPage } from './pages/MetricsPage';
import { NotificationsPage } from './pages/NotificationsPage';
import { OverviewPage } from './pages/OverviewPage';
import { RcaPage } from './pages/RcaPage';
import { RecoveryHistoryPage } from './pages/RecoveryHistoryPage';
import { RemediationPage } from './pages/RemediationPage';
import { SettingsPage } from './pages/SettingsPage';
import { TopologyPage } from './pages/TopologyPage';
import { TracesPage } from './pages/TracesPage';

const RequireAuth: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user, loading } = useAuth();
  const location = useLocation();

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#F8FAFC] text-[13.5px] text-[#475569]">
        Verifying session…
      </div>
    );
  }

  if (!user) {
    return <Navigate to="/login" state={{ from: location.pathname + location.search }} replace />;
  }

  return <>{children}</>;
};

function IncidentRoute({ page: Page }: { page: React.ComponentType }) {
  const { incidentId } = useParams();
  return <Page key={incidentId} />;
}

export const App: React.FC = () => (
  <AuthProvider>
    <BrowserRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route
          element={
            <RequireAuth>
              <ObservabilityProvider>
                <AppShell />
              </ObservabilityProvider>
            </RequireAuth>
          }
        >
          <Route index element={<OverviewPage />} />
          <Route path="applications" element={<ApplicationsPage />} />
          <Route path="applications/:applicationId" element={<ApplicationsPage />} />
          <Route path="incidents" element={<IncidentsPage />} />
          <Route path="incidents/:incidentId" element={<IncidentRoute page={IncidentWorkspacePage} />} />
          <Route path="rca" element={<RcaPage />} />
          <Route path="rca/:incidentId" element={<IncidentRoute page={RcaPage} />} />
          <Route path="investigation" element={<AiInvestigationPage />} />
          <Route path="investigation/:incidentId" element={<IncidentRoute page={AiInvestigationPage} />} />
          <Route path="topology" element={<TopologyPage />} />
          <Route path="infrastructure" element={<InfrastructurePage />} />
          <Route path="capacity" element={<CapacityPage />} />
          <Route path="metrics" element={<MetricsPage />} />
          <Route path="logs" element={<LogsPage />} />
          <Route path="traces" element={<TracesPage />} />
          <Route path="remediation" element={<RemediationPage />} />
          <Route path="remediation/:incidentId" element={<IncidentRoute page={RemediationPage} />} />
          <Route path="history" element={<RecoveryHistoryPage />} />
          <Route path="history/:incidentId" element={<IncidentRoute page={RecoveryHistoryPage} />} />
          <Route path="notifications" element={<NotificationsPage />} />
          <Route path="intelligence" element={<AiIntelligencePage />} />
          <Route path="knowledge" element={<KnowledgeBasePage />} />
          <Route path="evaluation" element={<EvaluationPage />} />
          <Route path="settings" element={<SettingsPage />} />
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  </AuthProvider>
);

export default App;
