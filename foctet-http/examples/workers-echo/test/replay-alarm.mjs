import { FoctetReplay as Replay } from "../build/index.js";
export { default } from "../build/index.js";

export class FoctetReplay extends Replay {
  constructor(state, env) {
    super(state, env);
    this.storage = state.storage;
  }

  async fetch(request) {
    const body = await request.clone().arrayBuffer();
    const result = await super.fetch(request);
    if (result.status === 201) {
      const deadline = new DataView(body).getBigUint64(16) * 1000n;
      if (await this.storage.getAlarm() !== Number(deadline)) {
        throw new Error("Replay alarm does not match the absolute retention deadline");
      }
    }
    return result;
  }
}
