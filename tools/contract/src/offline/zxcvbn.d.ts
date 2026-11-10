// SPDX-License-Identifier: AGPL-3.0-or-later
declare module "zxcvbn" {
  const estimate: (password: string, userInputs: string[]) => unknown;
  export default estimate;
}
