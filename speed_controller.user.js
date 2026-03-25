// ==UserScript==
// @name         智能视频调速助手
// @namespace    https://github.com/your-repo/speed-controller
// @version      1.2.0
// @description  智慧树知到、智慧职教+、超星学习通视频加速与安全保护
// @author       You
// @match        *://*.zhihuishu.com/*
// @match        *://*.zhihuishu.com.cn/*
// @match        *://*.zjy2.icve.com.cn/*
// @match        *://*.icve.com.cn/*
// @match        *://*.chaoxing.com/*
// @match        *://*.sschaoxing.com/*
// @run-at       document-start
// @grant        none
// @updateURL    https://example.com/update.meta.js
// ==/UserScript==

(function () {
    'use strict';

    function createRuntime(targetWindow) {
        const doc = targetWindow.document;
        const locationLike = targetWindow.location || { host: '', pathname: '', search: '' };
        const storage = targetWindow.localStorage || { getItem() { return null; }, setItem() {} };
        const logs = [];
        const trackedHashes = new Map();
        const originalToString = Function.prototype.toString;
        const platformTable = {
            zhihuishu: { hosts: ['zhihuishu.com', 'zhihuishu.com.cn'], selector: '.videoArea video', keywords: ['course', 'study', 'video'] },
            icve: { hosts: ['zjy2.icve.com.cn', 'icve.com.cn'], selector: '.jw-video, video', keywords: ['course', 'lesson', 'preview'] },
            chaoxing: { hosts: ['chaoxing.com', 'sschaoxing.com'], selector: '#video_html5_api, video', keywords: ['course', 'lesson', 'video'] }
        };
        const speeds = (() => {
            const values = [1, 1.25, 1.5, 2, 2.25, 2.5, 3];
            for (let speed = 3.25; speed <= 16; speed += 0.25) {
                values.push(Number(speed.toFixed(2)));
            }
            return values;
        })();
        const baselineGlobals = {
            windowProps: Object.getOwnPropertyNames(targetWindow).length
        };
        const storageKey = hashString(String(locationLike.pathname || '') + String(locationLike.search || ''));
        const panelKey = hashString(String(locationLike.host || '') + ':panel');
        let currentSpeed = normalizeSpeed(Number(storage.getItem(storageKey)) || 1);
        let safeMode = false;
        let panel = null;
        let observer = null;
        let whiteScreenHits = 0;
        let enforceTimer = null;
        let integrityTimer = null;
        let selfCheckTimer = null;

        function hashString(input) {
            let value = 2166136261;
            for (let index = 0; index < input.length; index += 1) {
                value ^= input.charCodeAt(index);
                value += (value << 1) + (value << 4) + (value << 7) + (value << 8) + (value << 24);
            }
            return 'speed_' + (value >>> 0).toString(16);
        }

        function normalizeSpeed(value) {
            if (!Number.isFinite(value)) {
                return 1;
            }
            return Math.min(16, Math.max(1, Number(value.toFixed(2))));
        }

        function recordSecurity(type, details, stack) {
            logs.unshift({
                timestamp: new Date().toISOString(),
                type,
                details,
                stack: stack || new Error().stack || '',
                pid: 'browser'
            });
            if (logs.length > 100) {
                logs.pop();
            }
        }

        function getSecurityReport() {
            return logs.slice(0, 100);
        }

        function registerIntegrity(name, fn) {
            trackedHashes.set(name, hashString(originalToString.call(fn)));
        }

        function verifyGlobals() {
            const currentWindowProps = Object.getOwnPropertyNames(targetWindow).length;
            return {
                suspiciousHook: Boolean(targetWindow.__hooked || targetWindow.__tampered__),
                extraWindowProps: currentWindowProps - baselineGlobals.windowProps
            };
        }

        function enterSafeMode(reason, stack) {
            if (safeMode) {
                return;
            }
            safeMode = true;
            currentSpeed = 0;
            recordSecurity('SECURITY_ERROR', reason, stack);
            const video = findMainVideo();
            if (video) {
                try {
                    video.playbackRate = 0;
                } catch {}
            }
            updatePanel();
        }

        function verifyCaller(stack) {
            if (!stack) {
                return true;
            }
            const whitelist = ['speed_controller', '<anonymous>', 'onclick', 'addEventListener', 'userscript'];
            return whitelist.some((item) => stack.includes(item));
        }

        function verifyIntegrity() {
            if (Function.prototype.toString !== originalToString) {
                enterSafeMode('Function.prototype.toString 被篡改', new Error().stack);
                throw new Error('SecurityError');
            }
            const globalReport = verifyGlobals();
            if (globalReport.suspiciousHook) {
                enterSafeMode('检测到全局挂钩标记', new Error().stack);
                throw new Error('SecurityError');
            }
            const targets = { clampSpeed, getSpeed, setSpeed };
            for (const [name, signature] of trackedHashes.entries()) {
                if (hashString(originalToString.call(targets[name])) !== signature) {
                    enterSafeMode(name + ' 完整性校验失败', new Error().stack);
                    throw new Error('SecurityError');
                }
            }
            if (globalReport.extraWindowProps > 200) {
                recordSecurity('GLOBAL_MUTATION', JSON.stringify(globalReport), new Error().stack);
            }
            return true;
        }

        function clampSpeed(speed) {
            if (safeMode) {
                return 0;
            }
            return normalizeSpeed(speed);
        }

        function getSpeed() {
            return safeMode ? 0 : currentSpeed;
        }

        function findProfile() {
            const host = String(locationLike.host || '');
            return Object.values(platformTable).find((item) => item.hosts.some((value) => host.includes(value))) || null;
        }

        function scoreVideo(video, keywords) {
            const width = Number(video.videoWidth || video.clientWidth || 0);
            const height = Number(video.videoHeight || video.clientHeight || 0);
            const duration = Number(video.duration || 0);
            const meta = [
                video.id,
                video.className,
                video.currentSrc || video.src || '',
                video.getAttribute ? video.getAttribute('aria-label') : ''
            ].join(' ').toLowerCase();
            const keywordScore = keywords.reduce((count, keyword) => count + (meta.includes(keyword) ? 100000 : 0), 0);
            return (width * height) + (duration * 100) + keywordScore;
        }

        function findMainVideo() {
            const profile = findProfile();
            if (profile && typeof doc.querySelector === 'function') {
                const matched = doc.querySelector(profile.selector);
                if (matched) {
                    return matched;
                }
            }
            const videos = Array.from(doc.querySelectorAll('video'));
            if (videos.length === 0) {
                return null;
            }
            if (videos.length === 1) {
                return videos[0];
            }
            const keywords = profile ? profile.keywords : ['course', 'lesson', 'main', 'study'];
            return videos.reduce((best, current) => scoreVideo(current, keywords) > scoreVideo(best, keywords) ? current : best);
        }

        function updatePanel() {
            if (!panel) {
                return;
            }
            const title = panel.querySelector('#speed-controller-title');
            if (title) {
                title.textContent = getSpeed() + 'x';
            }
            panel.querySelectorAll('.speed-btn').forEach((button) => {
                const value = Number(button.dataset.speed);
                button.style.background = value === getSpeed() ? '#4CAF50' : '#333';
            });
        }

        function enforceSpeed() {
            const video = findMainVideo();
            if (!video) {
                return false;
            }
            const targetSpeed = getSpeed();
            if (Math.abs(Number(video.playbackRate || 1) - targetSpeed) > 0.01) {
                video.playbackRate = targetSpeed;
            }
            return true;
        }

        function setSpeed(nextSpeed) {
            verifyIntegrity();
            const stack = new Error().stack || '';
            if (!verifyCaller(stack)) {
                enterSafeMode('非法调用栈', stack);
                throw new Error('SecurityError');
            }
            currentSpeed = clampSpeed(nextSpeed);
            storage.setItem(storageKey, String(currentSpeed));
            enforceSpeed();
            updatePanel();
            return currentSpeed;
        }

        registerIntegrity('clampSpeed', clampSpeed);
        registerIntegrity('getSpeed', getSpeed);
        registerIntegrity('setSpeed', setSpeed);

        function removeWarningNode(node) {
            if (!node || node.nodeType !== 1) {
                return;
            }
            const className = String(node.className || '').toLowerCase();
            const text = String(node.textContent || '').toLowerCase();
            const matched = ['speed', '倍速', '不允许', '禁止', '加速'].some((keyword) => className.includes(keyword) || text.includes(keyword));
            if (matched && node.parentNode) {
                node.parentNode.removeChild(node);
            }
        }

        function createPanel() {
            if (!doc.body || panel) {
                return;
            }
            panel = doc.createElement('div');
            panel.id = 'speed-controller-panel';
            panel.style.cssText = 'position:fixed;top:20px;right:20px;width:60px;max-height:220px;background:rgba(0,0,0,.8);color:#fff;z-index:2147483647;border-radius:6px;overflow-y:auto;overflow-x:hidden;font-size:12px;user-select:none;display:flex;flex-direction:column;padding:5px;box-sizing:border-box;opacity:.8;';
            const saved = storage.getItem(panelKey);
            if (saved) {
                try {
                    const position = JSON.parse(saved);
                    if (position && position.top && position.left) {
                        panel.style.top = position.top;
                        panel.style.left = position.left;
                        panel.style.right = 'auto';
                    }
                } catch {}
            }
            const title = doc.createElement('div');
            title.id = 'speed-controller-title';
            title.style.cssText = 'text-align:center;margin-bottom:4px;padding-bottom:4px;border-bottom:1px solid #444;';
            panel.appendChild(title);
            speeds.forEach((speed) => {
                const button = doc.createElement('button');
                button.type = 'button';
                button.className = 'speed-btn';
                button.dataset.speed = String(speed);
                button.textContent = speed + 'x';
                button.style.cssText = 'width:100%;margin:2px 0;padding:2px 0;color:#fff;border:none;border-radius:3px;cursor:pointer;';
                button.addEventListener('click', (event) => {
                    event.preventDefault();
                    event.stopPropagation();
                    setSpeed(speed);
                });
                panel.appendChild(button);
            });
            let dragging = false;
            let startX = 0;
            let startY = 0;
            let startLeft = 0;
            let startTop = 0;
            panel.addEventListener('mousedown', (event) => {
                if (event.target && event.target.tagName === 'BUTTON') {
                    return;
                }
                dragging = true;
                startX = event.clientX;
                startY = event.clientY;
                startLeft = panel.offsetLeft;
                startTop = panel.offsetTop;
            });
            targetWindow.addEventListener('mousemove', (event) => {
                if (!dragging) {
                    return;
                }
                panel.style.left = startLeft + (event.clientX - startX) + 'px';
                panel.style.top = startTop + (event.clientY - startY) + 'px';
                panel.style.right = 'auto';
            });
            targetWindow.addEventListener('mouseup', () => {
                if (!dragging) {
                    return;
                }
                dragging = false;
                storage.setItem(panelKey, JSON.stringify({ left: panel.style.left, top: panel.style.top }));
            });
            doc.body.appendChild(panel);
            updatePanel();
        }

        function installShortcuts() {
            targetWindow.addEventListener('keydown', (event) => {
                if (!event.ctrlKey || !event.shiftKey) {
                    return;
                }
                const key = String(event.key || '').toLowerCase();
                if (key !== 'u' && key !== 'd') {
                    return;
                }
                event.preventDefault();
                event.stopImmediatePropagation();
                const currentIndex = speeds.indexOf(getSpeed());
                const nextIndex = key === 'u'
                    ? Math.min(speeds.length - 1, currentIndex + 1)
                    : Math.max(0, currentIndex - 1);
                setSpeed(speeds[nextIndex]);
            }, true);
        }

        function installObserver() {
            if (!doc.body || observer) {
                return;
            }
            observer = new targetWindow.MutationObserver((mutations) => {
                mutations.forEach((mutation) => {
                    Array.from(mutation.addedNodes || []).forEach(removeWarningNode);
                });
            });
            observer.observe(doc.body, { childList: true, subtree: true });
        }

        function installTimers() {
            enforceTimer = targetWindow.setInterval(enforceSpeed, 100);
            integrityTimer = targetWindow.setInterval(() => {
                try {
                    verifyIntegrity();
                } catch {}
            }, 2000);
            selfCheckTimer = targetWindow.setInterval(() => {
                if (!doc.body) {
                    return;
                }
                if (String(doc.body.innerHTML || '').trim() === '') {
                    whiteScreenHits += 1;
                    if (whiteScreenHits > 10) {
                        enterSafeMode('检测到白屏或无响应', new Error().stack);
                    }
                } else {
                    whiteScreenHits = 0;
                }
            }, 1000);
        }

        function init() {
            const boot = () => {
                if (!doc.body) {
                    targetWindow.setTimeout(boot, 50);
                    return;
                }
                installObserver();
                createPanel();
                installShortcuts();
                installTimers();
                enforceSpeed();
            };
            boot();
        }

        function destroy() {
            if (enforceTimer) {
                targetWindow.clearInterval(enforceTimer);
            }
            if (integrityTimer) {
                targetWindow.clearInterval(integrityTimer);
            }
            if (selfCheckTimer) {
                targetWindow.clearInterval(selfCheckTimer);
            }
            if (observer) {
                observer.disconnect();
            }
            if (panel && panel.parentNode) {
                panel.parentNode.removeChild(panel);
            }
        }

        const api = {
            getSpeed,
            setSpeed,
            verifyIntegrity,
            getSecurityReport,
            isSafeMode() {
                return safeMode;
            },
            destroy
        };

        Object.defineProperty(targetWindow, 'speed_controller_safe', {
            value: Object.freeze(api),
            configurable: false,
            writable: false
        });

        return { init };
    }

    createRuntime(window).init();
})();
