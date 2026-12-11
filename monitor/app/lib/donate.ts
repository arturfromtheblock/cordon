// Project links shown in the footer. The donation QR code (lib/donate-qr.json) is generated from DONATE_BTC by
// scripts/build-donate-qr.mjs – run it again after changing the address (a test fails while they differ).

export const REPO_URL = 'https://github.com/arturfromtheblock/cordon';
export const LICENSE = 'MIT';
export const DONATE_BTC = 'bc1qlpdkr5djv0mpz948wh2dutq48qnaazaauxxlh0';

/** BIP-21 payment URI (what wallets read from the QR code) */
export const donateUri = (address: string = DONATE_BTC) => `bitcoin:${address}`;
