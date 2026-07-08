import { ethers } from "hardhat";

export async function getSigners() {
  return ethers.getSigners();
}
