export const NOTIFY_STORAGE_KEY = 'ztab.notify';

const NOTIFICATION_TITLE = 'ztab approval';

export interface NotificationMessage {
  title: typeof NOTIFICATION_TITLE;
  body: string;
  tag: string;
}

export type NotifyToggleState = 'on' | 'off' | 'blocked' | 'unsupported';

export interface Notifier {
  allowed: () => boolean;
  hidden: () => boolean;
  show: (message: NotificationMessage, onClick: () => void) => void;
}

export const projectNotification = (input: { projectId: string; credentialName: string; waiting: number }): NotificationMessage => ({
  title: NOTIFICATION_TITLE,
  body: `${input.credentialName}: ${String(input.waiting)} ${input.waiting === 1 ? 'operation waits' : 'operations wait'} for approval`,
  tag: `ztab-project-${input.projectId}`,
});

export const releaseNotification = (input: { releaseId: string; credentialName: string; profileName: string }): NotificationMessage => ({
  title: NOTIFICATION_TITLE,
  body: `${input.credentialName}: release of ${input.profileName} waits for approval`,
  tag: `ztab-release-${input.releaseId}`,
});

const notificationsSupported = (): boolean => 'Notification' in globalThis;

const notifyPreference = (): boolean => {
  try {
    return window.localStorage.getItem(NOTIFY_STORAGE_KEY) === 'on';
  } catch {
    return false;
  }
};

const storeNotifyPreference = (on: boolean): boolean => {
  try {
    if (on) window.localStorage.setItem(NOTIFY_STORAGE_KEY, 'on');
    else window.localStorage.removeItem(NOTIFY_STORAGE_KEY);
    return true;
  } catch {
    return false;
  }
};

export const notifyToggleState = (): NotifyToggleState => {
  if (!notificationsSupported()) return 'unsupported';
  if (Notification.permission === 'denied') return 'blocked';
  return notifyPreference() && Notification.permission === 'granted' ? 'on' : 'off';
};

export const enableNotifications = async (): Promise<NotifyToggleState> => {
  if (!notificationsSupported()) return 'unsupported';
  storeNotifyPreference(true);
  const permission = await Notification.requestPermission();
  if (permission === 'granted') return 'on';
  storeNotifyPreference(false);
  return permission === 'denied' ? 'blocked' : 'off';
};

export const disableNotifications = (): NotifyToggleState => {
  storeNotifyPreference(false);
  return notifyToggleState();
};

export const browserNotifier: Notifier = {
  allowed: () => notifyToggleState() === 'on',
  hidden: () => document.visibilityState === 'hidden',
  show: (message, onClick) => {
    const notification = new Notification(message.title, { body: message.body, tag: message.tag });
    notification.addEventListener('click', () => {
      window.focus();
      onClick();
      notification.close();
    });
  },
};
