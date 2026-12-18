"""Run from the project root against a disposable local PostgreSQL cluster."""
import os
from concurrent.futures import ThreadPoolExecutor
import subprocess
import time
from pathlib import Path

import requests


def sql(query):
    return subprocess.check_output(['psql', '-XAt', '-v', 'ON_ERROR_STOP=1', '-c', query], text=True).strip()


def api(path, token='', method='GET', status=200, **kwargs):
    response = requests.request(method, 'https://127.0.0.1:8080/api/' + path,
                                headers={'Authorization': 'Bearer ' + token}, timeout=5, **kwargs)
    assert response.status_code == status, (path, response.status_code, response.text)
    return response.json()


def register(name, status=200):
    api('auth/register', method='POST', status=status,
        json=dict(login=name, password=name+'-password'))


def login(name, status=200):
    return api('auth/login', method='POST', status=status,
               json=dict(login=name, password=name+'-password')).get('token')


def upload(token, name):
    data = Path('demo', name).read_bytes()
    return api('import', token, 'POST', files={'file': (name, data)})['added']


def test():
    assert sql("SELECT count(*) FROM pg_tables WHERE schemaname='public'") == '5'
    api('stats', status=401)
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(register, ['alice', 'bob']))
        register('alice', 409)
        login('unknown', 401)
        api('auth/login', method='POST', status=401, json=dict(login='alice', password='bob-password'))
        a, b = pool.map(login, ['alice', 'bob'])
        counts = pool.map(upload, [a, b], ['demo-firewall.log', 'demo-router.conf'])
        assert list(counts) == [30, 2]

    assert api('stats', a)['configs'] == api('stats', b)['events'] == 0
    assert api('records', a)['total'] == 30
    assert api('records', b)['total'] == 2
    for owner, other in [(a, b), (b, a)]:
        rid = api('records', owner, 'POST', json=dict(record_type=1, device_name='same', user_id=1))['id']
        path = 'records/' + str(rid)
        for method in ['GET', 'PUT', 'DELETE']:
            api(path, other, method, 404, json=dict(severity=5))
        api(path, owner, 'PUT', json=dict(severity=4))
        assert api(path, owner)['severity'] == 4
        api(path, owner, 'DELETE')
        api(path, owner, status=404)
    assert sql("SELECT count(*) FROM devices WHERE name='same'") == '2'
    assert api('stats', a)['records'] == 30
    assert api('stats', b)['records'] == 2
    api('auth/logout', a, 'POST')
    api('stats', a, status=401)
    api('stats', b)
    print('Multi-user API OK')


def browser_test():
    from selenium import webdriver
    from selenium.webdriver.common.by import By
    from selenium.webdriver.support.ui import WebDriverWait
    from selenium.webdriver.support import expected_conditions as conditions
    import shutil

    options = webdriver.ChromeOptions()
    options.binary_location = shutil.which('chromium')
    options.add_argument('--headless')
    options.add_experimental_option('mobileEmulation', {
        'deviceMetrics': {'width': 390, 'height': 844, 'pixelRatio': 1}})
    service = webdriver.ChromeService(executable_path=shutil.which('chromedriver'))
    with webdriver.Chrome(service=service, options=options) as page:
        wait = WebDriverWait(page, 5)

        def field(selector):
            return wait.until(conditions.visibility_of_element_located((By.CSS_SELECTOR, selector)))

        page.get('https://127.0.0.1:8080/login.html')
        field('#showRegister').click()
        field('#newLogin').send_keys('mobile')
        field('#newPassword').send_keys('mobile-password')
        field('#repeatPassword').send_keys('mobile-password')
        field('#registerForm button').click()
        field('#loginMessage.ok')
        field('#password').send_keys('mobile-password')
        field('#loginForm button').click()
        wait.until(conditions.text_to_be_present_in_element((By.ID, 'statRecords'), '0'))
        field('.page-bar button').click()
        field('#login').send_keys('alice')
        field('#password').send_keys('alice-password')
        field('#loginForm button').click()
        wait.until(conditions.text_to_be_present_in_element((By.ID, 'statRecords'), '30'))
        print('Mobile registration and account switching OK')


if __name__ == '__main__':
    assert Path(os.environ['PGHOST']).name.startswith('.netaudit-test.') and os.environ['PGDATABASE'] == 'na_test'
    with subprocess.Popen(['./netaudit'], env=dict(os.environ, PGUSER='na_app', NETAUDIT_BIND='127.0.0.1')) as server:
        try:
            for _ in range(100):
                assert server.poll() is None
                try:
                    api('auth/status')
                    break
                except requests.ConnectionError:
                    time.sleep(.05)
            assert server.poll() is None
            test()
            if os.environ.get("TEST_BROWSER") == "1":
                browser_test()
        finally:
            server.terminate()
