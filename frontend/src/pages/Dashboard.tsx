/**
 * Dashboard Page - EVIDEX
 *
 * Main dashboard showing system overview and recent activity.
 * General purpose dashboard with navigation cards (legacy/fallback).
 */

import React from 'react';
import { Link } from 'react-router-dom';
import Layout from '../components/Layout';

const Dashboard: React.FC = () => {
  return (
    <Layout>
      <div className="p-8">
        <div className="section-header">
          <h1 className="section-title mb-2">EVIDEX Dashboard</h1>
          <p className="text-gray-400">
            Digital Evidence Management System - Navigate to sections below
          </p>
        </div>

        {/* Navigation Cards */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6 mb-12">
          {/* Evidence Card */}
          <Link to="/evidence" className="no-underline group">
            <div className="card-hover h-48 flex flex-col justify-center border-2 border-primary-500/20 hover:border-primary-500/50">
              <h2 className="m-0 mb-3 text-primary-400 text-2xl font-bold group-hover:text-glow transition-all duration-200">
                📁 Evidence
              </h2>
              <p className="m-0 text-gray-400 text-sm">
                Manage digital evidence files with encryption and chain of custody
              </p>
            </div>
          </Link>

          {/* Cases Card */}
          <Link to="/cases" className="no-underline group">
            <div className="card-hover h-48 flex flex-col justify-center border-2 border-success/20 hover:border-success/50">
              <h2 className="m-0 mb-3 text-success text-2xl font-bold transition-all duration-200">
                📋 Cases
              </h2>
              <p className="m-0 text-gray-400 text-sm">
                View and manage investigation cases and their associated evidence
              </p>
            </div>
          </Link>

          {/* Alerts Card */}
          <Link to="/alerts" className="no-underline group">
            <div className="card-hover h-48 flex flex-col justify-center border-2 border-warning/20 hover:border-warning/50">
              <h2 className="m-0 mb-3 text-warning text-2xl font-bold transition-all duration-200">
                🚨 Alerts
              </h2>
              <p className="m-0 text-gray-400 text-sm">
                Monitor security alerts and audit log anomalies
              </p>
            </div>
          </Link>

          {/* Reports Card */}
          <Link to="/reports" className="no-underline group">
            <div className="card-hover h-48 flex flex-col justify-center border-2 border-report/20 hover:border-report/50">
              <h2 className="m-0 mb-3 text-report text-2xl font-bold transition-all duration-200">
                📊 Reports
              </h2>
              <p className="m-0 text-gray-400 text-sm">
                Generate audit reports and compliance documentation
              </p>
            </div>
          </Link>
        </div>

        {/* Quick Stats Section */}
        <div>
          <h2 className="text-gray-200 mb-6 text-2xl font-bold">Quick Overview</h2>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
            <div className="stat-card border-2 border-primary-500/20">
              <div className="stat-number">--</div>
              <div className="stat-label">Total Evidence Files</div>
            </div>
            <div className="stat-card border-2 border-success/20">
              <div className="stat-number">--</div>
              <div className="stat-label">Active Cases</div>
            </div>
            <div className="stat-card border-2 border-warning/20">
              <div className="stat-number">--</div>
              <div className="stat-label">Pending Alerts</div>
            </div>
            <div className="stat-card border-2 border-report/20">
              <div className="stat-number">--</div>
              <div className="stat-label">Generated Reports</div>
            </div>
          </div>
        </div>
      </div>
    </Layout>
  );
};

export default Dashboard;
