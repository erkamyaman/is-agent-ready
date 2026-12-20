# Check a site before and after launch

Use this when someone asks whether a site is ready to go live, or why a search tool gives it less than 100. The `audit` command covers crawling, structured data and agent access. This guide covers what it cannot see: accounts, speed, many pages at once, law and leftovers.

Report three lists: **stops the launch**, **fix soon**, **could not check**. Give each finding its evidence (a URL and what came back) and one fix. Change nothing until the owner agrees.

## Before you start

Ask for the live or staging URL, the repository if there is one, and what the site does: shows information, collects forms, has accounts, sells, or hosts content from visitors. The legal part depends on it.

Tell the owner which outside services will receive the URL. Skip them for a staging or private address.

## Stops the launch

- The home page does not answer 200, or HTTP serves content instead of redirecting to HTTPS.
- `noindex` in the HTML or in an `X-Robots-Tag` header on pages that should be found. Check that staging settings did not reach production.
- `Disallow: /` for `User-agent: *`.
- A canonical link to another host, to localhost or to a page that answers 404.
- Sitemap addresses that answer 4xx or 5xx, or that use a staging host.
- A certificate that has expired, ends within two weeks without automatic renewal, or is for another name.
- Scripts or frames loaded over `http://` on an HTTPS page. Browsers block them.
- A real `.env` file in the repository, a server key in the browser bundle, or payment and CAPTCHA test keys on the live site. A key that was ever committed must be replaced, not only deleted.
- Placeholder analytics IDs such as `GTM-XXXX`.

## Many pages at once

Take the addresses from the sitemap and fetch them slowly, a few at a time. A rate limit on your own site will answer 429 and spoil the result, so crawl a local build when you can.

Check for repeated titles and descriptions, missing or several `h1`, images without `alt`, internal links that answer 404 or redirect, and `hreflang` pairs that do not point back to each other. List pages in the sitemap that nothing links to.

Titles over about 60 characters and descriptions outside about 50 to 160 may be cut or replaced in results. Google sets no length limit, so treat these as advice.

Some problems look like site errors and are not in the source:

- **Cloudflare email hiding.** It rewrites `mailto:` links to `/cdn-cgi/l/email-protection`, which answers 404 to crawlers, so every page with an address is reported for a broken link. Compare the live HTML with the build. Put `<!--email_off-->` and `<!--/email_off-->` around the content, or ask the owner to turn the feature off.
- **Missing slash at the end.** Links to `/talks` when the site serves `/talks/` add a redirect to every click. Check menus, search boxes and command palettes as well as normal links.
- **Encoded names.** A file with `@` in its name can redirect to `%40`. Link the final address.

## Speed

Run [PageSpeed Insights](https://pagespeed.web.dev/) for mobile and desktop on the home page and the most important page. Its API without a key shares a daily quota and often answers 429. Report that as not measured, and never as a score.

Separate the lab score from real visitor data. Good [Core Web Vitals](https://web.dev/articles/vitals) for 75% of visits are LCP up to 2.5 s, INP up to 200 ms and CLS up to 0.1. A small site may have no visitor data. Lab scores change between runs, so repeat before you compare.

## Search engine accounts

The owner signs in. Ask before adding a site, a user or a verification record.

| Service | What to do |
| --- | --- |
| [Google Search Console](https://search.google.com/search-console) | Add the domain, send the sitemap, inspect the home page and one deep page |
| [Bing Webmaster Tools](https://www.bing.com/webmasters) | Import from Search Console, then send the sitemap |
| [IndexNow](https://www.indexnow.org/documentation) | Host the key file and send changed addresses after a deploy. Bing and Yandex use it, Google does not |
| [Yandex Webmaster](https://webmaster.yandex.com/) | Worth it when visitors use Yandex. Verify with a file or a meta tag |
| [Ahrefs Webmaster Tools](https://ahrefs.com/webmaster-tools) | Free for verified sites. Read the issue list, not only the number |

Ahrefs counts pages without errors. Warnings and notices do not lower its health score, and the score changes only after a new crawl. Say which of these you fixed and which number is still from the old crawl.

## In a browser

Use a private window and a phone size. Do not send real forms.

- Compare the page before and after JavaScript runs. Titles, main text and links that exist only afterwards may be missed by AI crawlers.
- Look for console errors, failed requests, text that runs off the screen and controls that cover content.
- List requests and cookies before any choice in the cookie banner, then refuse, reload and list them again. Refusing must be as easy as accepting, and nothing optional should load after a refusal.
- Use the menu and the main form with the keyboard only.

## Leftovers

Search the pages and the repository for filler text, "coming soon", links to localhost, staging or `example.com`, and text in the wrong language. Ask the owner to confirm every statistic, customer logo and quote. Do not guess whether they are real.

## Mail

If the domain sends mail, check MX, SPF and DMARC records. DKIM needs the selector name, so ask for it or read the headers of a real message. The owner should send one message through the contact form and confirm that it arrives.

## Law

You can check that the documents exist, are linked from every page and match what the site really does. You cannot say that a site is legal. Say so, and recommend a lawyer for the final text.

- A privacy notice names who is responsible, what is collected, why, who receives it, how long it is kept and how to ask for deletion. Compare it with the forms, cookies and outside hosts you found.
- Consent for marketing is separate from the privacy notice, and its box starts empty.
- A shop shows the seller's details, the full price, delivery, returns and how to withdraw, before payment.
- A subscription says that it renews, how much it costs and how to cancel.
- A site with visitor content has a way to report it.

For visitors in Turkey, ask a lawyer about the KVKK notice and transfers abroad, VERBİS registration, law 6563 and ETBİS for online sales, İYS for marketing messages and law 5651 for hosted content. For visitors in the EU, ask about the GDPR and the ePrivacy rules.

## After launch

Repeat the audit on the live address, send the sitemap and changed addresses, and start a new crawl where the tool allows it. Record the date of every number. [Refresh](refresh.md) covers later visits.
