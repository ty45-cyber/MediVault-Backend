import { DeployFunction } from "hardhat-deploy/types";
import { HardhatRuntimeEnvironment } from "hardhat/types";

const func: DeployFunction = async function (hre: HardhatRuntimeEnvironment) {
  const { deployments, getNamedAccounts, network } = hre;
  const { deploy } = deployments;
  const { deployer } = await getNamedAccounts();

  console.log(`\n🏥 Deploying MediVault to ${network.name}...`);
  console.log(`   Deployer: ${deployer}`);

  const mediVault = await deploy("MediVault", {
    from: deployer,
    args: [],
    log: true,
    waitConfirmations: network.name === "sepolia" ? 3 : 1,
  });

  console.log(`\n✅ MediVault deployed at: ${mediVault.address}`);
  console.log(`   Network: ${network.name}`);
  console.log(`   Block: ${mediVault.receipt?.blockNumber}`);
  console.log(`   Gas used: ${mediVault.receipt?.gasUsed?.toString()}`);

  if (network.name === "sepolia" && process.env.ETHERSCAN_API_KEY) {
    console.log("\n📋 Verifying on Etherscan...");
    await hre.run("verify:verify", {
      address: mediVault.address,
      constructorArguments: [],
    });
  }
};

func.tags = ["MediVault", "all"];
export default func;