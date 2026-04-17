import React, { useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../auth/useAuth';
import { getUserRole } from '../utils/getUserRole';
import EvilEye from './EvilEye.tsx';
import ElectricBorder from '../components/ElectricBorder';

const Home: React.FC = () => {
  const navigate = useNavigate();
  const { isAuthenticated } = useAuth();

  useEffect(() => {
    if (isAuthenticated) {
      const role = getUserRole();
      if (role === 'admin') {
        navigate('/admin-dashboard');
      } else if (role === 'investigator') {
        navigate('/investigator-dashboard');
      } else if (role === 'auditor') {
        navigate('/auditor-dashboard');
      } else if (role === 'compliance_officer') {
        navigate('/compliance-dashboard');
      } else {
        navigate('/dashboard');
      }
    }
  }, [isAuthenticated, navigate]);

  const primaryServices = [
    {
      id: '1.0',
      title: 'Detection and Response',
      text: 'Real-time monitoring and guided incident response for evidence and case activity anomalies.',
    },
    {
      id: '2.0',
      title: 'Zero Trust Enforcement',
      text: 'Fresh authentication, temporary privileges, and context-aware validations for critical operations.',
      featured: true,
    },
    {
      id: '3.0',
      title: 'Reporting and Compliance',
      text: 'Generate custody, integrity, and deletion reports ready for legal and audit workflows.',
    },
  ];

  const offerItems = [
    {
      title: 'SIEM Augmentation',
      text: 'Unify telemetry, evidence events, and alert posture into one operational signal layer.',
    },
    {
      title: 'Security Use Cases',
      text: 'Scenario-specific playbooks for chain-of-custody integrity, insider risk, and retention controls.',
    },
    {
      title: 'Forensic Readiness',
      text: 'Build investigation-ready workflows with immutable logging and rapid evidence retrieval patterns.',
    },
  ];

  const detailedFeatures = [
    {
      title: 'Secure Evidence Intake',
      text: 'Upload validation, hashing, encryption at rest, and custody-aware metadata capture from first touch.',
    },
    {
      title: 'Integrity Assurance',
      text: 'On-demand plus continuous integrity verification with automatic alerts for drift or tamper indicators.',
    },
    {
      title: 'Chain of Custody',
      text: 'Immutable custody timeline, signed notes/comments, transfers, and action-level traceability.',
    },
    {
      title: 'Incident and Alert Operations',
      text: 'Alert analytics, incident workflows, responder assignment, and timeline-based investigation context.',
    },
    {
      title: 'Governance and Reporting',
      text: 'Compliance posture, control mapping, JSON/PDF exports, and policy-managed operational oversight.',
    },
    {
      title: 'Security Controls',
      text: 'MFA, session revocation, risk scoring, policy approvals, and managed hash migration workflows.',
    },
  ];

  const roles = [
    {
      role: 'System Administrator',
      text: 'Manages users, policies, retention actions, and security governance operations.',
    },
    {
      role: 'Investigator',
      text: 'Handles evidence intake, case collaboration, verification, and active investigation workflows.',
    },
    {
      role: 'Auditor',
      text: 'Performs read-focused verification, chain-of-custody review, and audit report generation.',
    },
    {
      role: 'Compliance Officer',
      text: 'Maps controls to artifacts, tracks gaps, and produces compliance-ready audit packages.',
    },
  ];

  const scrollToSection = (sectionId: string) => {
    const el = document.getElementById(sectionId);
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  };

  return (
    <div className="home-shell">
      <div className="home-aura" aria-hidden="true" />
      <div className="home-grid" aria-hidden="true" />

      <div className="home-container">
        <header className="home-topbar home-topbar-fixed">
          <button className="brand-lockup" onClick={() => navigate('/')}>
            <span className="brand-glyph" />
            <span>EVIDEX</span>
          </button>

          <nav className="home-nav-links" aria-label="Primary navigation">
            <button onClick={() => window.scrollTo({ top: 0, behavior: 'smooth' })}>Home</button>
            <button onClick={() => scrollToSection('services-section')}>Services</button>
            <button onClick={() => scrollToSection('product-section')}>Product</button>
            <button onClick={() => scrollToSection('features-section')}>Features</button>
            <button onClick={() => scrollToSection('roles-section')}>Roles</button>
            <button onClick={() => scrollToSection('about-section')}>About</button>
          </nav>

          <div className="home-top-actions">
            <button className="pill-btn" onClick={() => navigate('/login')}>Login</button>
            <button className="pill-btn pill-btn-primary" onClick={() => navigate('/signup')}>Sign up</button>
          </div>
        </header>

        <main className="home-sections">
          <section className="hero-block hero-structure">
            <div className="hero-main-grid">
              <div>
                <h1 className="hero-title">
                  <span className="hero-brand">EVIDEX</span>
                  <span className="hero-title-sub">Detection and Response</span>
                </h1>
                <p className="eyebrow hero-eyebrow-below">[ our services ]</p>
                <p className="hero-subtitle hero-subtitle-inline">
                  We amplify threat visibility and automated incident response to safeguard digital evidence,
                  operational continuity, and legal defensibility.
                </p>
              </div>
              <div className="hero-eye-wrap" aria-hidden="true">
                <EvilEye
                  eyeColor="#7bff53"
                  intensity={0.5}
                  pupilSize={1.15}
                  irisWidth={0.25}
                  glowIntensity={0.65}
                  scale={0.8}
                  noiseScale={1}
                  pupilFollow={1}
                  flameSpeed={0.8}
                  backgroundColor="#000000"
                />
              </div>
            </div>
          </section>

          <section id="services-section" className="content-section offer-structure">
            <div className="offer-head section-head-center">
              <p className="eyebrow">[ more services ]</p>
              <h2>What we offer</h2>
              <p className="offer-copy">
                Built for secure digital evidence operations with practical controls and rapid response.
              </p>
            </div>

            <div className="offer-card-grid">
              {offerItems.map((item) => (
                <article key={item.title} className="offer-card">
                  <span className="offer-card-chip" aria-hidden="true">◉</span>
                  <h3>{item.title}</h3>
                  <p>{item.text}</p>
                  <button className="offer-card-link" onClick={() => navigate('/login')}>
                    Explore More ↗
                  </button>
                </article>
              ))}
            </div>
          </section>

          <section id="product-section" className="content-section services-structure">
            <div className="section-head section-head-center">
              <p className="eyebrow">[ core capabilities ]</p>
              <h2>Tailored digital security solutions</h2>
            </div>

            <div className="service-card-row">
              {primaryServices.map((item) => (
                <ElectricBorder
                  key={item.id}
                  color="#7bff53"
                  speed={0.2}
                  chaos={0.14}
                  thickness={2}
                  className={`service-electric ${item.featured ? 'service-electric-featured' : ''}`}
                  style={{ borderRadius: 16 }}
                >
                  <article className={`service-panel ${item.featured ? 'service-panel-featured' : ''}`}>
                    <div className="service-panel-head">
                      <span>[ {item.id} ]</span>
                      <button onClick={() => navigate('/login')} className="service-arrow">↗</button>
                    </div>
                    <h3>{item.title}</h3>
                    <p>{item.text}</p>
                  </article>
                </ElectricBorder>
              ))}
            </div>
          </section>

          <section id="features-section" className="content-section">
            <div className="section-head section-head-center">
              <p className="eyebrow">[ detailed features ]</p>
              <h2>Platform features that matter in investigations</h2>
            </div>

            <div className="pillar-grid">
              {detailedFeatures.map((feature) => (
                <article key={feature.title} className="glass-card">
                  <h3>{feature.title}</h3>
                  <p>{feature.text}</p>
                </article>
              ))}
            </div>
          </section>

          <section id="roles-section" className="content-section">
            <div className="section-head section-head-center">
              <p className="eyebrow">[ role responsibilities ]</p>
              <h2>Clear responsibilities by user role</h2>
            </div>

            <div className="workflow-grid">
              {roles.map((item, index) => (
                <article key={item.role} className="workflow-card">
                  <span className="workflow-step">[ 0{index + 1} ]</span>
                  <h3>{item.role}</h3>
                  <p>{item.text}</p>
                </article>
              ))}
            </div>
          </section>

          <section id="about-section" className="content-section footer-structure">
            <div className="footer-brand-col">
              <h2>EVIDEX</h2>
              <p>tailored digital security solutions</p>
            </div>

            <div className="footer-link-grid">
              <div>
                <p className="eyebrow">[ services ]</p>
                <ul>
                  <li>Detection and Response</li>
                  <li>Zero Trust Enforcement</li>
                  <li>Reporting and Analytics</li>
                  <li>Advisory Services</li>
                </ul>
              </div>
              <div>
                <p className="eyebrow">[ explore ]</p>
                <ul>
                  <li><button onClick={() => navigate('/signup')}>About us</button></li>
                  <li><button onClick={() => navigate('/login')}>Contact</button></li>
                </ul>
              </div>
              <div>
                <p className="eyebrow">[ connect ]</p>
                <ul>
                  <li>LinkedIn</li>
                </ul>
              </div>
            </div>

            <div className="footer-bottom">
              <span>Copyright 2026 by EVIDEX.</span>
              <span>All rights reserved.</span>
            </div>
          </section>
        </main>

      </div>
    </div>
  );
};

export default Home;
