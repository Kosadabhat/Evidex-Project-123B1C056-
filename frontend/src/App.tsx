/**
 * EVIDEX Application Root
 * 
 * Main application component with routing configuration.
 * Defines all application routes and navigation structure.
 */

import React from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import './App.css';

// Import page components
import Home from './pages/Home';
import Login from './pages/Login';
import AdminDashboard from './pages/AdminDashboard';
import InvestigatorDashboard from './pages/InvestigatorDashboard';
import AuditorDashboard from './pages/AuditorDashboard';
import ComplianceDashboard from './pages/ComplianceDashboard';
import Evidence from './pages/Evidence';
import Cases from './pages/Cases';
import Alerts from './pages/Alerts';
import Incidents from './pages/Incidents';
import Reports from './pages/Reports';
import Security from './pages/Security';

// Import components
import ProtectedRoute from './components/ProtectedRoute';
import { getDashboardPathForRole, getUserRole } from './utils/getUserRole';

const RoleDashboardRedirect: React.FC = () => (
  <Navigate to={getDashboardPathForRole(getUserRole())} replace />
);

const App: React.FC = () => {
  return (
    <BrowserRouter
      future={{
        v7_startTransition: true,
        v7_relativeSplatPath: true,
      }}
    >
      <Routes>
        {/* Public Routes */}
        <Route path="/" element={<Home />} />
        <Route path="/login" element={<Login />} />
        <Route path="/login/admin" element={<Login />} />
        <Route path="/login/investigator" element={<Login />} />
        <Route path="/login/auditor" element={<Login />} />
        <Route path="/login/compliance" element={<Login />} />
        <Route path="/signup" element={<Login />} />
        
        {/* Protected Routes - Role-Based Dashboards */}
        <Route 
          path="/admin-dashboard" 
          element={
            <ProtectedRoute allowedRoles={['admin']}>
              <AdminDashboard />
            </ProtectedRoute>
          } 
        />
        <Route 
          path="/investigator-dashboard" 
          element={
            <ProtectedRoute allowedRoles={['investigator', 'admin']}>
              <InvestigatorDashboard />
            </ProtectedRoute>
          } 
        />
        <Route 
          path="/auditor-dashboard" 
          element={
            <ProtectedRoute allowedRoles={['auditor', 'admin']}>
              <AuditorDashboard />
            </ProtectedRoute>
          } 
        />
        <Route
          path="/compliance-dashboard"
          element={
            <ProtectedRoute allowedRoles={['compliance_officer', 'admin']}>
              <ComplianceDashboard />
            </ProtectedRoute>
          }
        />
        
        {/* Protected Routes - General Dashboard (Legacy) */}
        <Route 
          path="/dashboard" 
          element={
            <ProtectedRoute>
              <RoleDashboardRedirect />
            </ProtectedRoute>
          } 
        />
        
        {/* Protected Routes - Main Application */}
        <Route 
          path="/evidence" 
          element={
            <ProtectedRoute>
              <Evidence />
            </ProtectedRoute>
          } 
        />
        <Route 
          path="/cases" 
          element={
            <ProtectedRoute>
              <Cases />
            </ProtectedRoute>
          } 
        />
        <Route 
          path="/alerts" 
          element={
            <ProtectedRoute allowedRoles={['admin']}>
              <Alerts />
            </ProtectedRoute>
          } 
        />
        <Route
          path="/incidents"
          element={
            <ProtectedRoute allowedRoles={['admin', 'auditor', 'compliance_officer']}>
              <Incidents />
            </ProtectedRoute>
          }
        />
        <Route 
          path="/reports" 
          element={
            <ProtectedRoute>
              <Reports />
            </ProtectedRoute>
          } 
        />
        <Route
          path="/security"
          element={
            <ProtectedRoute>
              <Security />
            </ProtectedRoute>
          }
        />
        
        {/* Catch-all route - redirect to home */}
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  );
};

export default App;
