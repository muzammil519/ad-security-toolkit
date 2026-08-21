import { createContext, useContext, useState, useCallback } from 'react';
import { api, getSession, setSession, clearSession } from './api';

const AuthContext = createContext(null);

const ROLE_RANK = { VIEWER: 0, SECURITY_ANALYST: 1, ADMIN: 2 };

export function AuthProvider({ children }) {
  const [session, setSessionState] = useState(getSession());

  const login = useCallback(async (username, password) => {
    const data = await api.login(username, password);
    setSession(data);
    setSessionState({ token: data.access_token, role: data.role, username: data.username });
  }, []);

  const logout = useCallback(() => {
    clearSession();
    setSessionState({ token: null, role: null, username: null });
  }, []);

  const hasRole = useCallback(
    (minimumRole) => {
      if (!session.role) return false;
      return ROLE_RANK[session.role] >= ROLE_RANK[minimumRole];
    },
    [session.role]
  );

  const value = {
    isAuthenticated: !!session.token,
    username: session.username,
    role: session.role,
    login,
    logout,
    hasRole,
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within AuthProvider');
  return ctx;
}
