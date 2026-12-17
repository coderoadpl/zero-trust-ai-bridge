import { basePathFromMountPrefix, type PublicBasePath } from '#core/contract/index.js';

export const appBasePath = (): PublicBasePath => basePathFromMountPrefix(import.meta.env.BASE_URL);

export const appHref = (route: string): string => `${appBasePath()}${route}`;

export const appRoutePath = (pathname: string): string => {
  const base = appBasePath();
  if (base === '') return pathname;
  if (pathname === base) return '/';
  return pathname.startsWith(`${base}/`) ? pathname.slice(base.length) : pathname;
};
