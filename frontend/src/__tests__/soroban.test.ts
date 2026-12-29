import { NETWORK_PRESETS, stroopsToXlm, xlmToStroops } from '../lib/stellarHelpers';

describe('soroban helpers', () => {
  test('stroopsToXlm and xlmToStroops conversions', () => {
    expect(xlmToStroops('10')).toBe(100_000_000n);
    expect(xlmToStroops('1.25')).toBe(12_500_000n);
    expect(stroopsToXlm(100_000_000n)).toBe('10');
    expect(stroopsToXlm(12_500_000n)).toBe('1.25');
  });

  test('NETWORK_PRESETS includes testnet and mainnet SAC addresses', () => {
    expect(NETWORK_PRESETS.testnet.xlmSacAddress).toMatch(/^C[A-Z2-7]{55}$/);
    expect(NETWORK_PRESETS.mainnet.xlmSacAddress).toMatch(/^C[A-Z2-7]{55}$/);
  });
});
