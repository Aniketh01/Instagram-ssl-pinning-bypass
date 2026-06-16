/*
 * instagram-unpin.js
 *
 * Author: Aniketh01
 *
 * Frida agent that disables TLS certificate validation / pinning in the
 * Instagram Android app so HTTPS traffic can be inspected through an
 * intercepting proxy (mitmproxy, Burp, etc.).
 *
 * It addresses the three trust layers the app actually uses:
 *
 *   1. The platform Conscrypt trust manager (TrustManagerImpl), used by the
 *      Java/OkHttp request paths.
 *   2. javax.net.ssl.SSLContext, by swapping in a permissive TrustManager
 *      for any context the app initialises.
 *   3. Meta's native "Tigon" networking stack (TigonMNSServiceHolder), which
 *      carries the bulk of the Instagram API traffic (i.instagram.com,
 *      graph.instagram.com) and pins independently of the JVM trust store.
 *
 * Tested with Instagram 422.x and 433.x on Android 15 (arm64), on Frida 16.7.x
 * and 17.x. On Frida 17 load it through the `frida` CLI, which bundles the Java
 * bridge that raw scripts no longer get.
 *
 * FOR AUTHORISED SECURITY RESEARCH AND TESTING ONLY. Use exclusively on
 * devices and accounts you own or are explicitly permitted to test.
 */

'use strict';

(function main() {
    var TAG = '[unpin] ';
    function log(msg) { console.log(TAG + msg); }

    var TIGON_HOLDER = 'com.facebook.tigon.tigonmns.TigonMNSServiceHolder';
    var tigonPatched = false;

    /* ------------------------------------------------------------------ *
     * 1. Conscrypt platform trust manager
     *    checkTrustedRecursive() returns the validated chain; returning an
     *    empty list signals "trusted, nothing to add" without throwing.
     * ------------------------------------------------------------------ */
    function patchConscrypt() {
        Java.perform(function () {
            try {
                var ArrayList = Java.use('java.util.ArrayList');
                var Tmi = Java.use('com.android.org.conscrypt.TrustManagerImpl');

                if (!Tmi.checkTrustedRecursive) {
                    log('conscrypt: checkTrustedRecursive not present, skipping');
                    return;
                }

                Tmi.checkTrustedRecursive.implementation = function () {
                    return ArrayList.$new();
                };
                log('conscrypt: TrustManagerImpl.checkTrustedRecursive neutralised');
            } catch (err) {
                log('conscrypt: patch failed -> ' + err);
            }
        });
    }

    /* ------------------------------------------------------------------ *
     * 2. SSLContext.init — force a no-op X509TrustManager
     * ------------------------------------------------------------------ */
    function patchSSLContext() {
        Java.perform(function () {
            try {
                var X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
                var SSLContext = Java.use('javax.net.ssl.SSLContext');

                var Permissive = Java.registerClass({
                    name: 'com.research.PermissiveTrustManager',
                    implements: [X509TrustManager],
                    methods: {
                        checkClientTrusted: function (chain, authType) {},
                        checkServerTrusted: function (chain, authType) {},
                        getAcceptedIssuers: function () { return []; }
                    }
                });

                var managers = [Permissive.$new()];
                var init = SSLContext.init.overload(
                    '[Ljavax.net.ssl.KeyManager;',
                    '[Ljavax.net.ssl.TrustManager;',
                    'java.security.SecureRandom'
                );

                init.implementation = function (km, tm, rng) {
                    init.call(this, km, managers, rng);
                };
                log('SSLContext.init wrapped with permissive trust manager');
            } catch (err) {
                log('SSLContext: patch failed -> ' + err);
            }
        });
    }

    /* ------------------------------------------------------------------ *
     * 3. Tigon (Meta native networking)
     *
     *    The relevant entry point is TigonMNSServiceHolder.initHybrid(...).
     *    Its first argument is a TigonMNSConfig on which we relax certificate
     *    handling before the real call runs. The overload set varies between
     *    builds, so we match by argument shape rather than a fixed index.
     * ------------------------------------------------------------------ */
    function pickInitHybridOverload(Holder) {
        var hucTypes = [
            'com.facebook.tigon.tigonhuc.HucClient',
            'com.facebook.tigon.huc.HucClient'
        ];
        var providerTypes = [
            'com.facebook.tigon.iface.TigonServiceHolderProvider',
            'com.facebook.tigon.iface.TigonServiceHolder'
        ];
        var CONFIG = 'com.facebook.tigon.tigonmns.TigonMNSConfig';
        var STR = 'java.lang.String';

        var chosen = null;
        Holder.initHybrid.overloads.forEach(function (ol, i) {
            var t = ol.argumentTypes.map(function (a) { return a.className; });

            // (Config, String, Huc, boolean, Provider, String[, boolean])
            var shapeA =
                (t.length === 6 || t.length === 7) &&
                t[0] === CONFIG && t[1] === STR &&
                hucTypes.indexOf(t[2]) !== -1 &&
                t[3] === 'boolean' &&
                providerTypes.indexOf(t[4]) !== -1 &&
                t[5] === STR &&
                (t.length === 6 || t[6] === 'boolean');

            // Older shape: (Config, String, Huc, Provider, String, boolean)
            var shapeB =
                t.length === 6 &&
                t[0] === CONFIG && t[1] === STR &&
                hucTypes.indexOf(t[2]) !== -1 &&
                providerTypes.indexOf(t[3]) !== -1 &&
                t[4] === STR && t[5] === 'boolean';

            if (shapeA || shapeB) {
                chosen = ol;
                log('tigon: matched initHybrid overload #' + i + ' (' + t.join(', ') + ')');
            }
        });
        return chosen;
    }

    // Resolve TigonMNSServiceHolder, falling back to scanning every class loader.
    // The default class factory loader often can't see the app's own classes
    // early in startup even though the class is already loaded, so we look for a
    // loader that can and bind a factory to it. Returns the usable class or null.
    function resolveHolder() {
        try {
            return Java.use(TIGON_HOLDER);
        } catch (e) {}
        var found = null;
        try {
            Java.enumerateClassLoaders({
                onMatch: function (loader) {
                    if (found) return;
                    try {
                        var factory = Java.ClassFactory.get(loader);
                        var klass = factory.use(TIGON_HOLDER);
                        Java.classFactory.loader = loader; // make later Java.use() work too
                        found = klass;
                    } catch (e) {}
                },
                onComplete: function () {}
            });
        } catch (e) {}
        return found;
    }

    // Returns true only if the initHybrid hook was actually installed. A return
    // of false means "try again later" -- typically the class shows up in the
    // loaded-class set a few ms before any class loader can resolve it.
    function patchTigon() {
        var installed = false;
        Java.perform(function () {
            var Holder = resolveHolder();
            if (!Holder) {
                return; // not resolvable yet -> caller should retry
            }

            var ol = pickInitHybridOverload(Holder);
            if (!ol) {
                Holder.initHybrid.overloads.forEach(function (o, i) {
                    log('tigon: unmatched overload #' + i + ' (' +
                        o.argumentTypes.map(function (a) { return a.className; }).join(', ') + ')');
                });
                log('tigon: no compatible initHybrid overload found');
                return;
            }

            ol.implementation = function () {
                var cfg = arguments[0];
                relaxTigonConfig(cfg);
                log('tigon: initHybrid intercepted, certificate handling relaxed');
                return ol.apply(this, arguments);
            };
            installed = true;
        });
        return installed;
    }

    function relaxTigonConfig(cfg) {
        // Each setter is best-effort; not every build exposes all of them.
        try { if (cfg.setEnableCertificateVerificationWithProofOfPossession)
                  cfg.setEnableCertificateVerificationWithProofOfPossession(false); } catch (e) {}
        try { if (cfg.setTrustSandboxCertificates)
                  cfg.setTrustSandboxCertificates(true); } catch (e) {}
        try { if (cfg.setForceHttp2)
                  cfg.setForceHttp2(true); } catch (e) {}
    }

    /* ------------------------------------------------------------------ *
     * Tigon trigger
     *
     * initHybrid must be hooked BEFORE it runs, and TigonMNSServiceHolder is
     * only loaded once its native library is mapped. Two complementary
     * triggers maximise reliability on a fresh spawn:
     *
     *   (a) Hook the SoLoader callback that fires as the backing .so loads,
     *       then install the Tigon patch from there.
     *   (b) A safe poll that watches the *already-loaded* class set with
     *       enumerateLoadedClassesSync(). This never force-resolves the class
     *       (calling Java.use on it before its native lib is ready crashes the
     *       app with NoClassDefFoundError), so it is safe to run repeatedly.
     *
     * Whichever observes the class first installs the patch; a single guard
     * flag prevents a double hook.
     * ------------------------------------------------------------------ */
    function installTigonOnce() {
        if (tigonPatched) return;
        // Only latch the guard once the hook is genuinely installed, so a failed
        // early attempt (class not yet resolvable) doesn't block later retries.
        if (patchTigon()) {
            tigonPatched = true;
        }
    }

    function triggerViaSoLoader() {
        Java.perform(function () {
            try {
                var Mapping = Java.use('com.facebook.soloader.MergedSoMapping$Invoke_JNI_OnLoad');
                Mapping.libappstatelogger2_so.implementation = function () {
                    var ret = this.libappstatelogger2_so();
                    installTigonOnce();
                    return ret;
                };
            } catch (e) {
                // Class not loaded yet; the poll below will cover it.
            }
        });
    }

    function triggerViaPoll(attempt) {
        if (tigonPatched) return;
        Java.perform(function () {
            if (tigonPatched) return;
            var present = false;
            try {
                present = Java.enumerateLoadedClassesSync().indexOf(TIGON_HOLDER) !== -1;
            } catch (e) {}

            if (present) {
                installTigonOnce();
            }
            // Keep polling until the hook is actually installed: the class can
            // appear in the loaded set a few ms before Java.use() can resolve it.
            if (!tigonPatched) {
                if (attempt < 6000) {
                    setTimeout(function () { triggerViaPoll(attempt + 1); }, 4);
                } else {
                    log('tigon: gave up waiting for TigonMNSServiceHolder');
                }
            }
        });
    }

    /* ----------------------------- run ------------------------------- */
    log('starting Instagram TLS unpinning');
    triggerViaSoLoader();
    triggerViaPoll(0);
    patchConscrypt();
    patchSSLContext();
})();
