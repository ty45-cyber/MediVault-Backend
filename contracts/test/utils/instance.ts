import { createInstance } from "fhevmjs/node";

export async function createInstances(contractAddress: string, ethers: any, signer: any) {
  const instance = await createInstance({
    chainId: 31337,
    networkUrl: "http://localhost:8545",
  });
  return instance;
}
