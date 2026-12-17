export type KillSwitch = 'off' | 'agent-writes' | 'all' | 'true';

export const normalizedKillSwitch = (killSwitch: KillSwitch): Exclude<KillSwitch, 'true'> =>
  killSwitch === 'true' ? 'agent-writes' : killSwitch;

export const stopsAgentWrites = (killSwitch: KillSwitch): boolean => normalizedKillSwitch(killSwitch) !== 'off';

export const stopsOwnerUndo = (killSwitch: KillSwitch): boolean => normalizedKillSwitch(killSwitch) === 'all';

export const stopsAgentEventStreams = (killSwitch: KillSwitch): boolean => normalizedKillSwitch(killSwitch) === 'all';
