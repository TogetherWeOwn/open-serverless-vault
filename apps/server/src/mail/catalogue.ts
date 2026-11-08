// SPDX-License-Identifier: AGPL-3.0-or-later

// Static email template catalogue EM-01..EM-16.
//
// Every subject, body and footer reason below is S4-pending (security-adjacent copy awaiting
// the Security Engineer's review). Ship as written or as the S4-edited successor, never a
// paraphrase. A changed string changes in the text and HTML parts in the same commit.
//
// `〈name〉` marks a value interpolated from the template's typed parameter object. `params`
// maps each parameter name to its kind. This module is data only: no runtime imports and no
// registration.

export const CATALOGUE = {
  "EM-01": {
    subject: `Verify your email address`,
    body: `Verify your email address

You asked to create a vault account for 〈accountEmail〉 on 〈serverHost〉.
Open this link to verify it's your address and finish creating your account:

〈verifyUrl〉

This link works once, for the next 〈validForMinutes〉 minutes (until 〈expiryDateTime〉).
Asking for a new one stops this one working.

If you didn't ask to create an account, ignore this email — no account
has been created and the link simply stops working.`,
    reason: `you asked to verify this email address`,
    params: {
      accountEmail: "email",
      serverHost: "host",
      verifyUrl: "url",
      expiryDateTime: "date",
      validForMinutes: "count",
    },
    link: { param: "verifyUrl", label: `Verify my email address` },
  },
  "EM-02": {
    subject: `Verify your email address`,
    body: `Verify your email address

We need to confirm that 〈accountEmail〉 is the address for your vault
account on 〈serverHost〉. Open this link to verify it:

〈verifyUrl〉

This link works once and stops working at 〈expiryDateTime〉.
Asking for a new one stops this one working.

If you didn't ask for this, ignore this email — nothing about your
account changes unless the link is opened.`,
    reason: `we need to confirm this is your account's address`,
    params: {
      accountEmail: "email",
      serverHost: "host",
      verifyUrl: "url",
      expiryDateTime: "date",
    },
    link: { param: "verifyUrl", label: `Verify my email address` },
  },
  "EM-03": {
    subject: `Your code to change your email address`,
    body: `Confirm your new email address

You asked to change the email address on your vault account on
〈serverHost〉 to this address. Enter this code where you asked for
the change:

〈code〉

It works for 〈validForMinutes〉 minutes and can be used once. Don't
share it — anyone with this code can confirm the change.

If you didn't ask to change an account's address to yours, ignore this
email. Nothing changes unless this code is entered.`,
    reason: `you asked to change your account's email address`,
    params: {
      code: "code",
      serverHost: "host",
      validForMinutes: "count",
    },
  },
  "EM-04": {
    subject: `Your vault email address was changed`,
    body: `Your email address was changed

The email address for your vault account on 〈serverHost〉 was changed
from this address to 〈newAccountEmail〉 at 〈changeDateTime〉.

From now on, sign-in codes and account notices go to the new address.
Your master password and everything in your vault are unchanged.

If you didn't make this change, your account may not be safe: sign in
on 〈serverHost〉, change your master password, and check the address
shown in your account settings. If you can't sign in, contact whoever
runs this server.`,
    reason: `your account's email address was changed`,
    params: {
      newAccountEmail: "email",
      changeDateTime: "date",
      serverHost: "host",
    },
  },
  "EM-05": {
    subject: `〈inviterDisplayName〉 invited you to 〈serverName〉`,
    body: `You've been invited

Hello 〈invitedEmail〉,

〈inviterDisplayName〉 invited you to 〈serverName〉 (〈serverHost〉), a
vault for your passwords and other private items. Open this link to
accept the invitation and create your account:

〈inviteUrl〉

This link is only for 〈invitedEmail〉, works once, and stops working
at 〈expiryDateTime〉. Don't forward it — whoever opens it first can
use it.

If you weren't expecting an invitation, ignore this email. No account
has been created.

Your vault contents will be encrypted with a master password you
choose when you accept. Nobody who runs this server can read them or
reset that password for you, so choose one you can remember or keep
somewhere safe.`,
    reason: `you were invited to this server`,
    params: {
      invitedEmail: "email",
      inviterDisplayName: "displayName",
      serverName: "displayName",
      serverHost: "host",
      inviteUrl: "url",
      expiryDateTime: "date",
    },
    link: { param: "inviteUrl", label: `Accept the invitation` },
  },
  "EM-06": {
    subject: `A new device signed in to your vault`,
    body: `A new device signed in

A 〈deviceTypeWord〉 signed in to your vault account (〈accountEmail〉)
on 〈serverHost〉 for the first time at 〈signInDateTime〉.

If this was you — a new phone, browser or app — there's nothing to do.

If this wasn't you, someone has signed in as you. Act now: sign in on
〈serverHost〉, change your master password, and sign out your other
devices from your account settings. Changing your master password
signs out every device, including this new one.`,
    reason: `a new device signed in to your account`,
    params: {
      deviceTypeWord: "device",
      accountEmail: "email",
      signInDateTime: "date",
      serverHost: "host",
    },
  },
  "EM-07": {
    subject: `Your password hint`,
    body: `Your password hint

You asked for the password hint for your vault account
(〈accountEmail〉) on 〈serverHost〉. The hint you wrote when you set
your master password is:

〈hintText〉

The hint is all we can send: your master password itself isn't stored
anywhere we can read, and nobody who runs this server can reset it
for you.

If you didn't ask for your hint, anyone can request this email, but it
is only ever sent to this address — nothing has changed on your
account. Keep this email private, or delete it once it has done its
job: a hint helps whoever reads it guess your master password.`,
    reason: `you asked for your password hint`,
    params: {
      hintText: "hint",
      accountEmail: "email",
      serverHost: "host",
    },
  },
  "EM-08": {
    subject: `Your password hint`,
    body: `Your password hint

You asked for the password hint for your vault account
(〈accountEmail〉) on 〈serverHost〉. No hint was set for this account.

Your master password isn't stored anywhere we can read, and nobody
who runs this server can reset it for you. If it comes back to you,
you can add a hint in your account settings — somewhere only helpful
to you, since a hint also helps anyone it is shown to.

If you didn't ask for this, anyone can request this email, but it is
only ever sent to this address — nothing has changed on your account.`,
    reason: `you asked for your password hint`,
    params: {
      accountEmail: "email",
      serverHost: "host",
    },
  },
  "EM-09": {
    subject: `Delete your vault account`,
    body: `Delete your account

You asked to delete the vault account for 〈accountEmail〉 on
〈serverHost〉. Open this link to go to the deletion page:

〈deleteUrl〉

This link works once and stops working at 〈expiryDateTime〉.

Deleting is permanent. Your vault and everything in it are erased,
and nobody — including whoever runs this server — can bring them
back. This link doesn't recover your account or reset your master
password; there is no way to do either. After deleting, you can
create a new, empty account with the same address.

If you didn't ask to delete your account, ignore this email. Your
account is unchanged, and nothing is deleted unless the link's
deletion page is completed.`,
    reason: `you asked to delete your account`,
    params: {
      accountEmail: "email",
      deleteUrl: "url",
      expiryDateTime: "date",
      serverHost: "host",
    },
    link: { param: "deleteUrl", label: `Go to the deletion page` },
  },
  "EM-10": {
    subject: `Your sign-in code`,
    body: `Your sign-in code

You're signing in to your vault account (〈accountEmail〉) on
〈serverHost〉. Enter this code to finish signing in:

〈code〉

It works for 〈validForMinutes〉 minutes and can be used once. Asking
for a new code stops this one working. Don't share it — nobody from
this server will ever ask you for it anywhere but the sign-in screen
you're already on.

If you aren't signing in right now, someone may know your master
password: this code is only sent after the password step succeeds.
Don't enter it anywhere. When you can, sign in yourself, change your
master password, and check your signed-in devices.`,
    reason: `you're signing in with an email code`,
    params: {
      code: "code",
      accountEmail: "email",
      validForMinutes: "count",
      serverHost: "host",
    },
  },
  "EM-11": {
    subject: `Your set-up code for email sign-in`,
    body: `Set up email as your second step

You're setting up email codes as a second step for your vault account
(〈accountEmail〉) on 〈serverHost〉. Enter this code where you asked
for it:

〈code〉

It works for 〈validForMinutes〉 minutes and can be used once. This
code only proves you can read this inbox — it can't sign anyone in.

If you aren't setting up a second step, this code was asked for from
inside a signed-in session. Don't enter it. Sign in, check your
signed-in devices, and sign out anywhere you don't recognise.`,
    reason: `you're setting up email as a second step`,
    params: {
      code: "code",
      accountEmail: "email",
      validForMinutes: "count",
      serverHost: "host",
    },
  },
  "EM-12": {
    subject: `Your confirmation code`,
    body: `Confirm it's you

You asked to 〈actionLabel〉 on your vault account (〈accountEmail〉)
on 〈serverHost〉. Enter this code to confirm it's you:

〈code〉

It works for 〈validForMinutes〉 minutes and can be used once, for
that one action only. Don't share it.

If you didn't ask to 〈actionLabel〉, don't enter this code — nothing
changes without it. Sign in and check your signed-in devices.`,
    reason: `you asked to confirm it's you`,
    params: {
      code: "code",
      accountEmail: "email",
      validForMinutes: "count",
      actionLabel: "action",
      serverHost: "host",
    },
  },
  "EM-13": {
    subject: `Your second step was reset`,
    body: `Your second step was reset

Your recovery code was used to sign in to your vault account
(〈accountEmail〉) on 〈serverHost〉 at 〈recoveryDateTime〉. That means:

- every second-step method on your account has been removed, and
  that recovery code won't work again;
- your other devices and browsers have been signed out;
- browsers set to skip the second step won't any more.

Your master password and everything in your vault are unchanged.

To protect your account again, sign in and set up a new second step —
you'll be given a new recovery code when you do.

If you didn't use your recovery code, someone signed in with your
master password and your recovery code. Sign in if you can, change
your master password straight away, then set up a new second step. If
you can't sign in, contact whoever runs this server.`,
    reason: `your recovery code was used`,
    params: {
      accountEmail: "email",
      recoveryDateTime: "date",
      serverHost: "host",
    },
  },
  "EM-14": {
    subject: `Your second step was removed`,
    body: `Your second step was removed

An administrator of 〈serverName〉 (〈serverHost〉) removed the second
step from your vault account (〈accountEmail〉) at
〈removalDateTime〉. Every second-step method is now off, your
recovery code no longer works, and your other sign-ins have been
ended. Your master password and everything in your vault are
unchanged.

This is usually done to help someone who has lost their second step.
To protect your account again, sign in and set up a new second step —
you'll be given a new recovery code when you do.

If you didn't ask an administrator for help and don't know why this
happened, contact whoever runs this server and, in the meantime,
change your master password after signing in.`,
    reason: `your second step was removed`,
    params: {
      serverName: "displayName",
      serverHost: "host",
      accountEmail: "email",
      removalDateTime: "date",
    },
  },
  "EM-15": {
    subject: `A sign-in to your vault wasn't finished`,
    body: `A sign-in wasn't finished

At 〈attemptDateTime〉, the password step for your vault account
(〈accountEmail〉) on 〈serverHost〉 succeeded, but the second step
was never finished, so nobody signed in.

If this was you — you signed in and got interrupted, or couldn't get
to your second step — nothing is wrong and there's nothing to do.
Your second step did its job.

If this wasn't you, someone may know your master password and was
stopped by your second step. When you can, sign in, change your
master password, and check your signed-in devices.`,
    reason: `a sign-in to your account wasn't finished`,
    params: {
      attemptDateTime: "date",
      accountEmail: "email",
      serverHost: "host",
    },
  },
  "EM-16": {
    subject: `Test email from 〈serverName〉`,
    body: `Test email

This test was sent from 〈serverName〉 (〈serverHost〉) at
〈sentDateTime〉 to check that email sending is set up correctly.

If you're reading this in the inbox you sent it to, the test worked.
There's nothing to do, and this email isn't about any account.`,
    reason: `you sent a test email`,
    params: {
      serverName: "displayName",
      serverHost: "host",
      sentDateTime: "date",
    },
  },
} as const;
