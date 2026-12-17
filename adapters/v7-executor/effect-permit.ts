type Observation = Readonly<{ pin: string; generation: number; clockFloor: number }>;

class DurableObservation {
  readonly #observation: Observation;

  constructor(observed: Observation) {
    this.#observation = Object.freeze({ ...observed });
  }

  get pin() { return this.#observation.pin; }
  get generation() { return this.#observation.generation; }
  get clockFloor() { return this.#observation.clockFloor; }
}

export type V7EffectPermit = DurableObservation;
export type V7AuthorizeSocket = (signal: AbortSignal, proceed: (permit: V7EffectPermit) => 'request-issued' | undefined) => Promise<void>;

export const sealV7EffectPermit = (observation: Observation): V7EffectPermit => {
  const permit = new DurableObservation(observation);
  Object.freeze(permit);
  return permit;
};
