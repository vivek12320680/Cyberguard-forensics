import React, { createContext, useContext, useState, useEffect } from 'react';
import {
  api,
  getAuthToken,
  getRefreshToken,
  rememberLoginEmail,
  setAuthToken,
  setRefreshToken
} from '../services/api';

export interface User {
  id: string;
  name: string;
  email: string;
  role: string;
  organization: string;
  mustChangePassword: boolean;
}

interface AuthContextType {
  user: User | null;
  token: string | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  login: (email: string, password: string) => Promise<User>;
  register: (name: string, email: string, password: string, organization?: string) => Promise<User>;
  updateToken: (token: string) => void;
  refreshUser: () => Promise<void>;
  logout: () => void;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<User | null>(null);
  const [token, setToken] = useState<string | null>(getAuthToken());
  const [isLoading, setIsLoading] = useState<boolean>(true);

  useEffect(() => {
    const initializeAuth = async () => {
      const storedToken = getAuthToken();
      const storedRefresh = getRefreshToken();
      if (storedToken || storedRefresh) {
        try {
          const res = await api.getMe();
          setUser(res.user);
          setToken(getAuthToken());
        } catch (err) {
          console.warn('Session expired or invalid token:', err);
          setAuthToken(null);
          setRefreshToken(null);
          setToken(null);
          setUser(null);
        }
      }
      setIsLoading(false);
    };

    initializeAuth();
  }, []);

  const login = async (email: string, password: string): Promise<User> => {
    setIsLoading(true);
    try {
      const res = await api.login({ email, password });
      setAuthToken(res.token);
      if (res.refreshToken) setRefreshToken(res.refreshToken);
      rememberLoginEmail(res.user?.email || email);
      setToken(res.token);
      setUser(res.user);
      return res.user;
    } finally {
      setIsLoading(false);
    }
  };

  const register = async (name: string, email: string, password: string, organization?: string): Promise<User> => {
    setIsLoading(true);
    try {
      const res = await api.register({ name, email, password, organization });
      setAuthToken(res.token);
      if (res.refreshToken) setRefreshToken(res.refreshToken);
      rememberLoginEmail(res.user?.email || email);
      setToken(res.token);
      setUser(res.user);
      return res.user;
    } finally {
      setIsLoading(false);
    }
  };

  const refreshUser = async () => {
    const res = await api.getMe();
    setUser(res.user);
  };

  const updateToken = (newToken: string) => {
    setAuthToken(newToken);
    setToken(newToken);
  };

  const logout = () => {
    const currentRefresh = getRefreshToken();
    void api.logout(currentRefresh);
    setAuthToken(null);
    setRefreshToken(null);
    setToken(null);
    setUser(null);
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        token,
        isAuthenticated: !!user,
        isLoading,
        login,
        register,
        updateToken,
        refreshUser,
        logout
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};
