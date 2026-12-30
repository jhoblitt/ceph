import boto3
import pytest
import botocore.config
import requests

from botocore.auth import S3SigV4Auth
from botocore.auth import S3SigV4QueryAuth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from email.utils import formatdate
import http.client
import time
import xml.etree.ElementTree as ET
from urllib.parse import urlencode
from urllib.parse import urlsplit
from botocore.auth import HmacV1Auth
from botocore.auth import HmacV1QueryAuth

from .utils import assert_raises
from .utils import _get_status_and_error_code
from .utils import _get_status

from . import (
    configfile,
    setup_teardown,
    get_client,
    get_config_endpoint,
    get_main_api_name,
    get_main_aws_access_key,
    get_main_aws_secret_key,
    get_new_bucket,
    get_new_bucket_name,
    get_v2_client,
    get_config_ssl_verify
    )

def _add_header_create_object(headers, client=None):
    """ Create a new bucket, add an object w/header customizations
    """
    bucket_name = get_new_bucket()
    if client == None:
        client = get_client()
    key_name = 'foo'

    # pass in custom headers before PutObject call
    add_headers = (lambda **kwargs: kwargs['params']['headers'].update(headers))
    client.meta.events.register('before-call.s3.PutObject', add_headers)
    client.put_object(Bucket=bucket_name, Key=key_name)

    return bucket_name, key_name


def _add_header_create_bad_object(headers, client=None):
    """ Create a new bucket, add an object with a header. This should cause a failure
    """
    bucket_name = get_new_bucket()
    if client == None:
        client = get_client()
    key_name = 'foo'

    # pass in custom headers before PutObject call
    add_headers = (lambda **kwargs: kwargs['params']['headers'].update(headers))
    client.meta.events.register('before-call.s3.PutObject', add_headers)
    e = assert_raises(ClientError, client.put_object, Bucket=bucket_name, Key=key_name, Body='bar')

    return e


def _remove_header_create_object(remove, client=None):
    """ Create a new bucket, add an object without a header
    """
    bucket_name = get_new_bucket()
    if client == None:
        client = get_client()
    key_name = 'foo'

    # remove custom headers before PutObject call
    def remove_header(**kwargs):
        if (remove in kwargs['params']['headers']):
            del kwargs['params']['headers'][remove]

    client.meta.events.register('before-call.s3.PutObject', remove_header)
    client.put_object(Bucket=bucket_name, Key=key_name)

    return bucket_name, key_name

def _remove_header_create_bad_object(remove, client=None):
    """ Create a new bucket, add an object without a header. This should cause a failure
    """
    bucket_name = get_new_bucket()
    if client == None:
        client = get_client()
    key_name = 'foo'

    # remove custom headers before PutObject call
    def remove_header(**kwargs):
        if (remove in kwargs['params']['headers']):
            del kwargs['params']['headers'][remove]

    client.meta.events.register('before-call.s3.PutObject', remove_header)
    e = assert_raises(ClientError, client.put_object, Bucket=bucket_name, Key=key_name, Body='bar')

    return e


def _add_header_create_bucket(headers, client=None):
    """ Create a new bucket, w/header customizations
    """
    bucket_name = get_new_bucket_name()
    if client == None:
        client = get_client()

    # pass in custom headers before PutObject call
    add_headers = (lambda **kwargs: kwargs['params']['headers'].update(headers))
    client.meta.events.register('before-call.s3.CreateBucket', add_headers)
    client.create_bucket(Bucket=bucket_name)

    return bucket_name


def _add_header_create_bad_bucket(headers=None, client=None):
    """ Create a new bucket, w/header customizations that should cause a failure
    """
    bucket_name = get_new_bucket_name()
    if client == None:
        client = get_client()

    # pass in custom headers before PutObject call
    add_headers = (lambda **kwargs: kwargs['params']['headers'].update(headers))
    client.meta.events.register('before-call.s3.CreateBucket', add_headers)
    e = assert_raises(ClientError, client.create_bucket, Bucket=bucket_name)

    return e


def _remove_header_create_bucket(remove, client=None):
    """ Create a new bucket, without a header
    """
    bucket_name = get_new_bucket_name()
    if client == None:
        client = get_client()

    # remove custom headers before PutObject call
    def remove_header(**kwargs):
        if (remove in kwargs['params']['headers']):
            del kwargs['params']['headers'][remove]

    client.meta.events.register('before-call.s3.CreateBucket', remove_header)
    client.create_bucket(Bucket=bucket_name)

    return bucket_name

def _remove_header_create_bad_bucket(remove, client=None):
    """ Create a new bucket, without a header. This should cause a failure
    """
    bucket_name = get_new_bucket_name()
    if client == None:
        client = get_client()

    # remove custom headers before PutObject call
    def remove_header(**kwargs):
        if (remove in kwargs['params']['headers']):
            del kwargs['params']['headers'][remove]

    client.meta.events.register('before-call.s3.CreateBucket', remove_header)
    e = assert_raises(ClientError, client.create_bucket, Bucket=bucket_name)

    return e

def _get_s3sigv4_signer():
    """ Return a Signer object based on default user/secret/region.
    """
    creds = Credentials(
        access_key=get_main_aws_access_key(),
        secret_key=get_main_aws_secret_key(),
    )
    return S3SigV4Auth(credentials=creds, service_name="s3", region_name=get_main_api_name())

def _get_s3sigv4_query_signer():
    """ Return a query-string (presigning) Signer based on default user/secret/region.
    """
    creds = Credentials(
        access_key=get_main_aws_access_key(),
        secret_key=get_main_aws_secret_key(),
    )
    return S3SigV4QueryAuth(credentials=creds, service_name="s3",
                            region_name=get_main_api_name(), expires=100000)

#
# common tests
#

@pytest.mark.auth_common
def test_object_create_bad_md5_invalid_short():
    e = _add_header_create_bad_object({'Content-MD5':'YWJyYWNhZGFicmE='})
    status, error_code = _get_status_and_error_code(e.response)
    assert status == 400
    assert error_code == 'InvalidDigest'

@pytest.mark.auth_common
def test_object_create_bad_md5_bad():
    e = _add_header_create_bad_object({'Content-MD5':'rL0Y20xC+Fzt72VPzMSk2A=='})
    status, error_code = _get_status_and_error_code(e.response)
    assert status == 400
    assert error_code == 'BadDigest'

@pytest.mark.auth_common
def test_object_create_bad_md5_empty():
    e = _add_header_create_bad_object({'Content-MD5':''})
    status, error_code = _get_status_and_error_code(e.response)
    assert status == 400
    assert error_code == 'InvalidDigest'

@pytest.mark.auth_common
def test_object_create_bad_md5_none():
    bucket_name, key_name = _remove_header_create_object('Content-MD5')
    client = get_client()
    client.put_object(Bucket=bucket_name, Key=key_name, Body='bar')

def _call_with_unknown_expectation(func, **kwargs):
    """ Call func, whose request carries an Expect other than 100-continue.
    RFC 9110 section 10.1.1 lets a server answer such an expectation with
    417 (Expectation Failed), so accept that as well as success
    """
    try:
        func(**kwargs)
    except ClientError as e:
        if _get_status(e.response) != 417:
            raise

@pytest.mark.auth_common
def test_object_create_bad_expect_mismatch():
    bucket_name = get_new_bucket()
    client = get_client()
    key_name = 'foo'

    headers = {'Expect': 200}
    add_headers = (lambda **kwargs: kwargs['params']['headers'].update(headers))
    client.meta.events.register('before-call.s3.PutObject', add_headers)
    _call_with_unknown_expectation(client.put_object, Bucket=bucket_name, Key=key_name)

    client = get_client()
    client.put_object(Bucket=bucket_name, Key=key_name, Body='bar')

@pytest.mark.auth_common
def test_object_create_bad_expect_empty():
    bucket_name, key_name = _add_header_create_object({'Expect': ''})
    client = get_client()
    client.put_object(Bucket=bucket_name, Key=key_name, Body='bar')

@pytest.mark.auth_common
def test_object_create_bad_expect_none():
    bucket_name, key_name = _remove_header_create_object('Expect')
    client = get_client()
    client.put_object(Bucket=bucket_name, Key=key_name, Body='bar')

@pytest.mark.auth_common
# TODO: remove 'fails_on_rgw' and once we have learned how to remove the content-length header
@pytest.mark.fails_on_rgw
def test_object_create_bad_contentlength_empty():
    e = _add_header_create_bad_object({'Content-Length':''})
    status, error_code = _get_status_and_error_code(e.response)
    assert status == 400

@pytest.mark.auth_common
@pytest.mark.fails_on_mod_proxy_fcgi
def test_object_create_bad_contentlength_negative():
    # to test Content-Length=-1, we have to prevent the checksum calculation
    # from switching to STREAMING-UNSIGNED-PAYLOAD-TRAILER
    config = botocore.config.Config(request_checksum_calculation = 'when_required')
    client = get_client(config)
    bucket_name = get_new_bucket()
    key_name = 'foo'
    e = assert_raises(ClientError, client.put_object, Bucket=bucket_name, Key=key_name, ContentLength=-1)
    status = _get_status(e.response)
    assert status == 400

@pytest.mark.auth_common
# TODO: remove 'fails_on_rgw' and once we have learned how to remove the content-length header
@pytest.mark.fails_on_rgw
def test_object_create_bad_contentlength_none():
    remove = 'Content-Length'
    e = _remove_header_create_bad_object('Content-Length')
    status, error_code = _get_status_and_error_code(e.response)
    assert status == 411
    assert error_code == 'MissingContentLength'

@pytest.mark.auth_common
def test_object_create_bad_contenttype_invalid():
    bucket_name, key_name = _add_header_create_object({'Content-Type': 'text/plain'})
    client = get_client()
    client.put_object(Bucket=bucket_name, Key=key_name, Body='bar')

@pytest.mark.auth_common
def test_object_create_bad_contenttype_empty():
    client = get_client()
    key_name = 'foo'
    bucket_name = get_new_bucket()
    client.put_object(Bucket=bucket_name, Key=key_name, Body='bar', ContentType='')

@pytest.mark.auth_common
def test_object_create_bad_contenttype_none():
    bucket_name = get_new_bucket()
    key_name = 'foo'
    client = get_client()
    # as long as ContentType isn't specified in put_object it isn't going into the request
    client.put_object(Bucket=bucket_name, Key=key_name, Body='bar')


@pytest.mark.auth_common
# TODO: remove 'fails_on_rgw' and once we have learned how to remove the authorization header
@pytest.mark.fails_on_rgw
def test_object_create_bad_authorization_empty():
    e = _add_header_create_bad_object({'Authorization': ''})
    status, error_code = _get_status_and_error_code(e.response)
    assert status == 403

@pytest.mark.auth_common
# TODO: remove 'fails_on_rgw' and once we have learned how to pass both the 'Date' and 'X-Amz-Date' header during signing and not 'X-Amz-Date' before
@pytest.mark.fails_on_rgw
def test_object_create_date_and_amz_date():
    date = formatdate(usegmt=True)
    bucket_name, key_name = _add_header_create_object({'Date': date, 'X-Amz-Date': date})
    client = get_client()
    client.put_object(Bucket=bucket_name, Key=key_name, Body='bar')

@pytest.mark.auth_common
# TODO: remove 'fails_on_rgw' and once we have learned how to pass both the 'Date' and 'X-Amz-Date' header during signing and not 'X-Amz-Date' before
@pytest.mark.fails_on_rgw
def test_object_create_amz_date_and_no_date():
    date = formatdate(usegmt=True)
    bucket_name, key_name = _add_header_create_object({'Date': '', 'X-Amz-Date': date})
    client = get_client()
    client.put_object(Bucket=bucket_name, Key=key_name, Body='bar')

# the teardown is really messed up here. check it out
@pytest.mark.auth_common
# TODO: remove 'fails_on_rgw' and once we have learned how to remove the authorization header
@pytest.mark.fails_on_rgw
def test_object_create_bad_authorization_none():
    e = _remove_header_create_bad_object('Authorization')
    status, error_code = _get_status_and_error_code(e.response)
    assert status == 403

@pytest.mark.auth_common
# TODO: remove 'fails_on_rgw' and once we have learned how to remove the content-length header
@pytest.mark.fails_on_rgw
def test_bucket_create_contentlength_none():
    remove = 'Content-Length'
    _remove_header_create_bucket(remove)

@pytest.mark.auth_common
# TODO: remove 'fails_on_rgw' and once we have learned how to remove the content-length header
@pytest.mark.fails_on_rgw
def test_object_acl_create_contentlength_none():
    bucket_name = get_new_bucket()
    client = get_client()
    client.put_object(Bucket=bucket_name, Key='foo', Body='bar')

    remove = 'Content-Length'
    def remove_header(**kwargs):
        if (remove in kwargs['params']['headers']):
            del kwargs['params']['headers'][remove]

    client.meta.events.register('before-call.s3.PutObjectAcl', remove_header)
    client.put_object_acl(Bucket=bucket_name, Key='foo', ACL='public-read')

@pytest.mark.auth_common
def test_bucket_put_bad_canned_acl():
    bucket_name = get_new_bucket()
    client = get_client()

    headers = {'x-amz-acl': 'public-ready'}
    add_headers = (lambda **kwargs: kwargs['params']['headers'].update(headers))
    client.meta.events.register('before-call.s3.PutBucketAcl', add_headers)

    e = assert_raises(ClientError, client.put_bucket_acl, Bucket=bucket_name, ACL='public-read')
    status = _get_status(e.response)
    assert status == 400

@pytest.mark.auth_common
def test_bucket_create_bad_expect_mismatch():
    bucket_name = get_new_bucket_name()
    client = get_client()

    headers = {'Expect': 200}
    add_headers = (lambda **kwargs: kwargs['params']['headers'].update(headers))
    client.meta.events.register('before-call.s3.CreateBucket', add_headers)
    _call_with_unknown_expectation(client.create_bucket, Bucket=bucket_name)

@pytest.mark.auth_common
def test_bucket_create_bad_expect_empty():
    headers = {'Expect': ''}
    _add_header_create_bucket(headers)

@pytest.mark.auth_common
# TODO: The request isn't even making it to the RGW past the frontend
# This test had 'fails_on_rgw' before the move to boto3
@pytest.mark.fails_on_rgw
def test_bucket_create_bad_contentlength_empty():
    headers = {'Content-Length': ''}
    e = _add_header_create_bad_bucket(headers)
    status, error_code = _get_status_and_error_code(e.response)
    assert status == 400

@pytest.mark.auth_common
@pytest.mark.fails_on_mod_proxy_fcgi
def test_bucket_create_bad_contentlength_negative():
    headers = {'Content-Length': '-1'}
    e = _add_header_create_bad_bucket(headers)
    status = _get_status(e.response)
    assert status == 400

@pytest.mark.auth_common
# TODO: remove 'fails_on_rgw' and once we have learned how to remove the content-length header
@pytest.mark.fails_on_rgw
def test_bucket_create_bad_contentlength_none():
    remove = 'Content-Length'
    _remove_header_create_bucket(remove)

@pytest.mark.auth_common
# TODO: remove 'fails_on_rgw' and once we have learned how to manipulate the authorization header
@pytest.mark.fails_on_rgw
def test_bucket_create_bad_authorization_empty():
    headers = {'Authorization': ''}
    e = _add_header_create_bad_bucket(headers)
    status, error_code = _get_status_and_error_code(e.response)
    assert status == 403
    assert error_code == 'AccessDenied'

@pytest.mark.auth_common
# TODO: remove 'fails_on_rgw' and once we have learned how to manipulate the authorization header
@pytest.mark.fails_on_rgw
def test_bucket_create_bad_authorization_none():
    e = _remove_header_create_bad_bucket('Authorization')
    status, error_code = _get_status_and_error_code(e.response)
    assert status == 403
    assert error_code == 'AccessDenied'

@pytest.mark.auth_aws2
def test_object_create_bad_md5_invalid_garbage_aws2():
    v2_client = get_v2_client()
    headers = {'Content-MD5': 'AWS HAHAHA'}
    e = _add_header_create_bad_object(headers, v2_client)
    status, error_code = _get_status_and_error_code(e.response)
    assert status == 400
    assert error_code == 'InvalidDigest'

@pytest.mark.auth_aws2
# TODO: remove 'fails_on_rgw' and once we have learned how to manipulate the Content-Length header
@pytest.mark.fails_on_rgw
def test_object_create_bad_contentlength_mismatch_below_aws2():
    v2_client = get_v2_client()
    content = 'bar'
    length = len(content) - 1
    headers = {'Content-Length': str(length)}
    e = _add_header_create_bad_object(headers, v2_client)
    status, error_code = _get_status_and_error_code(e.response)
    assert status == 400
    assert error_code == 'BadDigest'

@pytest.mark.auth_aws2
# TODO: remove 'fails_on_rgw' and once we have learned how to manipulate the authorization header
@pytest.mark.fails_on_rgw
def test_object_create_bad_authorization_incorrect_aws2():
    v2_client = get_v2_client()
    headers = {'Authorization': 'AWS AKIAIGR7ZNNBHC5BKSUB:FWeDfwojDSdS2Ztmpfeubhd9isU='}
    e = _add_header_create_bad_object(headers, v2_client)
    status, error_code = _get_status_and_error_code(e.response)
    assert status == 403
    assert error_code == 'InvalidDigest'

@pytest.mark.auth_aws2
# TODO: remove 'fails_on_rgw' and once we have learned how to manipulate the authorization header
@pytest.mark.fails_on_rgw
def test_object_create_bad_authorization_invalid_aws2():
    v2_client = get_v2_client()
    headers = {'Authorization': 'AWS HAHAHA'}
    e = _add_header_create_bad_object(headers, v2_client)
    status, error_code = _get_status_and_error_code(e.response)
    assert status == 400
    assert error_code == 'InvalidArgument'

@pytest.mark.auth_aws2
def test_object_create_bad_ua_empty_aws2():
    v2_client = get_v2_client()
    headers = {'User-Agent': ''}
    bucket_name, key_name = _add_header_create_object(headers, v2_client)
    v2_client.put_object(Bucket=bucket_name, Key=key_name, Body='bar')

@pytest.mark.auth_aws2
def test_object_create_bad_ua_none_aws2():
    v2_client = get_v2_client()
    remove = 'User-Agent'
    bucket_name, key_name = _remove_header_create_object(remove, v2_client)
    v2_client.put_object(Bucket=bucket_name, Key=key_name, Body='bar')

@pytest.mark.auth_aws2
def test_object_create_bad_date_invalid_aws2():
    v2_client = get_v2_client()
    headers = {'x-amz-date': 'Bad Date'}
    e = _add_header_create_bad_object(headers, v2_client)
    status, error_code = _get_status_and_error_code(e.response)
    assert status == 403
    assert error_code == 'AccessDenied'

@pytest.mark.auth_aws2
def test_object_create_bad_date_empty_aws2():
    v2_client = get_v2_client()
    headers = {'x-amz-date': ''}
    e = _add_header_create_bad_object(headers, v2_client)
    status, error_code = _get_status_and_error_code(e.response)
    assert status == 403
    assert error_code == 'AccessDenied'

@pytest.mark.auth_aws2
# TODO: remove 'fails_on_rgw' and once we have learned how to remove the date header
@pytest.mark.fails_on_rgw
def test_object_create_bad_date_none_aws2():
    v2_client = get_v2_client()
    remove = 'x-amz-date'
    e = _remove_header_create_bad_object(remove, v2_client)
    status, error_code = _get_status_and_error_code(e.response)
    assert status == 403
    assert error_code == 'AccessDenied'

@pytest.mark.auth_aws2
def test_object_create_bad_date_before_today_aws2():
    v2_client = get_v2_client()
    headers = {'x-amz-date': 'Tue, 07 Jul 2010 21:53:04 GMT'}
    e = _add_header_create_bad_object(headers, v2_client)
    status, error_code = _get_status_and_error_code(e.response)
    assert status == 403
    assert error_code == 'RequestTimeTooSkewed'

@pytest.mark.auth_aws2
def test_object_create_bad_date_before_epoch_aws2():
    v2_client = get_v2_client()
    headers = {'x-amz-date': 'Tue, 07 Jul 1950 21:53:04 GMT'}
    e = _add_header_create_bad_object(headers, v2_client)
    status, error_code = _get_status_and_error_code(e.response)
    assert status == 403
    assert error_code == 'AccessDenied'

@pytest.mark.auth_aws2
def test_object_create_bad_date_after_end_aws2():
    v2_client = get_v2_client()
    headers = {'x-amz-date': 'Tue, 07 Jul 9999 21:53:04 GMT'}
    e = _add_header_create_bad_object(headers, v2_client)
    status, error_code = _get_status_and_error_code(e.response)
    assert status == 403
    assert error_code == 'RequestTimeTooSkewed'

@pytest.mark.auth_aws2
# TODO: remove 'fails_on_rgw' and once we have learned how to remove the date header
@pytest.mark.fails_on_rgw
def test_bucket_create_bad_authorization_invalid_aws2():
    v2_client = get_v2_client()
    headers = {'Authorization': 'AWS HAHAHA'}
    e = _add_header_create_bad_bucket(headers, v2_client)
    status, error_code = _get_status_and_error_code(e.response)
    assert status == 400
    assert error_code == 'InvalidArgument'

@pytest.mark.auth_aws2
@pytest.mark.fails_on_rgw
def test_bucket_create_bad_ua_empty_aws2():
    v2_client = get_v2_client()
    headers = {'User-Agent': ''}
    _add_header_create_bucket(headers, v2_client)

@pytest.mark.auth_aws2
@pytest.mark.fails_on_rgw
def test_bucket_create_bad_ua_none_aws2():
    v2_client = get_v2_client()
    remove = 'User-Agent'
    _remove_header_create_bucket(remove, v2_client)

@pytest.mark.auth_aws2
def test_bucket_create_bad_date_invalid_aws2():
    v2_client = get_v2_client()
    headers = {'x-amz-date': 'Bad Date'}
    e = _add_header_create_bad_bucket(headers, v2_client)
    status, error_code = _get_status_and_error_code(e.response)
    assert status == 403
    assert error_code == 'AccessDenied'

@pytest.mark.auth_aws2
def test_bucket_create_bad_date_empty_aws2():
    v2_client = get_v2_client()
    headers = {'x-amz-date': ''}
    e = _add_header_create_bad_bucket(headers, v2_client)
    status, error_code = _get_status_and_error_code(e.response)
    assert status == 403
    assert error_code == 'AccessDenied'

@pytest.mark.auth_aws2
# TODO: remove 'fails_on_rgw' and once we have learned how to remove the date header
@pytest.mark.fails_on_rgw
def test_bucket_create_bad_date_none_aws2():
    v2_client = get_v2_client()
    remove = 'x-amz-date'
    e = _remove_header_create_bad_bucket(remove, v2_client)
    status, error_code = _get_status_and_error_code(e.response)
    assert status == 403
    assert error_code == 'AccessDenied'

@pytest.mark.auth_aws2
def test_bucket_create_bad_date_before_today_aws2():
    v2_client = get_v2_client()
    headers = {'x-amz-date': 'Tue, 07 Jul 2010 21:53:04 GMT'}
    e = _add_header_create_bad_bucket(headers, v2_client)
    status, error_code = _get_status_and_error_code(e.response)
    assert status == 403
    assert error_code == 'RequestTimeTooSkewed'

@pytest.mark.auth_aws2
def test_bucket_create_bad_date_after_today_aws2():
    v2_client = get_v2_client()
    headers = {'x-amz-date': 'Tue, 07 Jul 2030 21:53:04 GMT'}
    e = _add_header_create_bad_bucket(headers, v2_client)
    status, error_code = _get_status_and_error_code(e.response)
    assert status == 403
    assert error_code == 'RequestTimeTooSkewed'

@pytest.mark.auth_aws2
def test_bucket_create_bad_date_before_epoch_aws2():
    v2_client = get_v2_client()
    headers = {'x-amz-date': 'Tue, 07 Jul 1950 21:53:04 GMT'}
    e = _add_header_create_bad_bucket(headers, v2_client)
    status, error_code = _get_status_and_error_code(e.response)
    assert status == 403
    assert error_code == 'AccessDenied'

@pytest.mark.auth_aws4
def test_sigv4_host_good():
    signer = _get_s3sigv4_signer()
    req = AWSRequest(
        method="GET",
        url=get_config_endpoint() + "/",
    )
    signer.add_auth(req)
    assert req.url is not None
    resp = requests.get(req.url, headers=dict(req.headers), verify=get_config_ssl_verify())
    assert(resp.status_code == 200)

@pytest.mark.auth_aws4
def test_sigv4_host_bad():
    # This passes even without the check in `get_v4_canonical_headers`
    # since the signatures don't match.
    signer = _get_s3sigv4_signer()
    req = AWSRequest(
        method="GET",
        url=get_config_endpoint() + "/",
    )
    signer.add_auth(req)
    authorization = req.headers['Authorization']
    authorization = authorization.replace("SignedHeaders=host;", "SignedHeaders=")
    del req.headers['Authorization']
    req.headers['Authorization'] = authorization
    assert req.url is not None
    resp = requests.get(req.url, headers=dict(req.headers), verify=get_config_ssl_verify())
    assert(resp.status_code == 403)

@pytest.mark.auth_aws4
def test_sigv4_xamz_good():
    signer = _get_s3sigv4_signer()
    req = AWSRequest(
        method="GET",
        url=get_config_endpoint() + "/",
        headers={"x-amz-benevolent": "good-header"},
    )
    signer.add_auth(req)
    assert req.url is not None
    resp = requests.get(req.url, headers=dict(req.headers), verify=get_config_ssl_verify())
    assert(resp.status_code == 200)

@pytest.mark.auth_aws4
def test_sigv4_xamz_bad():
    signer = _get_s3sigv4_signer()
    req = AWSRequest(
        method="GET",
        url=get_config_endpoint() + "/",
        headers={"x-amz-benevolent": "good-header"},
    )
    signer.add_auth(req)
    req.headers['x-amz-malevolent'] = 'evil-header'
    assert req.url is not None
    resp = requests.get(req.url, headers=dict(req.headers), verify=get_config_ssl_verify())
    assert(resp.status_code == 403)

@pytest.mark.auth_aws4
def test_sigv4_contenttype_good():
    signer = _get_s3sigv4_signer()
    req = AWSRequest(
        method="GET",
        url=get_config_endpoint() + "/",
        headers={"content-type": "application/octet-stream"},
    )
    signer.add_auth(req)
    assert req.url is not None
    resp = requests.get(req.url, headers=dict(req.headers), verify=get_config_ssl_verify())
    assert(resp.status_code == 200)

@pytest.mark.auth_aws4
def test_sigv4_contenttype_unsigned():
    # An unsigned Content-Type must be ACCEPTED: AWS documents it as optional
    # in the signature, and real S3 accepts it. See the rationale in
    # get_v4_canonical_headers() (src/rgw/rgw_auth_s3.cc).
    # test_sigv4_xamz_bad still pins the CVE-2026-54330 behaviour.
    signer = _get_s3sigv4_signer()
    req = AWSRequest(
        method="GET",
        url=get_config_endpoint() + "/",
    )
    signer.add_auth(req)
    req.headers["content-type"] = "application/octet-stream"
    assert req.url is not None
    resp = requests.get(req.url, headers=dict(req.headers), verify=get_config_ssl_verify())
    assert(resp.status_code == 200)

@pytest.mark.auth_aws4
def test_sigv4_missing_header():
    # This passes even without the check in `get_v4_canonical_headers`
    # since the signatures don't match.
    signer = _get_s3sigv4_signer()
    req = AWSRequest(
        method="GET",
        url=get_config_endpoint() + "/",
        headers={"x-amz-problematic": "dubious-header"},
    )
    signer.add_auth(req)
    del req.headers['x-amz-problematic']
    assert req.url is not None
    resp = requests.get(req.url, headers=dict(req.headers), verify=get_config_ssl_verify())
    assert(resp.status_code == 403)

@pytest.mark.auth_aws4
def test_sigv4_with_signed_content_sha256():
    signer = _get_s3sigv4_signer()
    req = AWSRequest(method="GET", url=get_config_endpoint() + "/")
    signer.add_auth(req)
    assert req.url is not None
    assert 'x-amz-content-sha256' in req.headers
    resp = requests.get(req.url, headers=dict(req.headers), verify=get_config_ssl_verify())
    assert(resp.status_code == 200)

@pytest.mark.auth_aws4
def test_sigv4_without_signed_content_sha256():
    # custom signer that excludes x-amz-content-sha256 from signed-headers
    class CustomAuth(S3SigV4Auth):
        def headers_to_sign(self, request):
            saved = request.headers['x-amz-content-sha256']
            del request.headers['x-amz-content-sha256']
            result = super().headers_to_sign(request)
            request.headers['x-amz-content-sha256'] = saved
            return result

    creds = Credentials(access_key=get_main_aws_access_key(),
                        secret_key=get_main_aws_secret_key())
    signer = CustomAuth(credentials=creds, service_name="s3",
                        region_name=get_main_api_name())
    req = AWSRequest(method="GET", url=get_config_endpoint() + "/")
    signer.add_auth(req)
    assert req.url is not None
    assert 'x-amz-content-sha256' in req.headers
    resp = requests.get(req.url, headers=dict(req.headers), verify=get_config_ssl_verify())
    assert(resp.status_code == 200)

@pytest.mark.auth_aws4
@pytest.mark.checksum
@pytest.mark.fails_on_rgw
def test_sigv4_trailer_list_whitespace_checksum():
    # X-Amz-Trailer is an HTTP list, so the white space around a comma is no
    # part of the names beside it: a checksum trailer listed next to such a
    # space is declared, and its value must be compared. A right value is
    # stored and a wrong one refused, with nothing stored. RGW splits the list
    # on commas alone, looks for a trailer whose name holds the space, finds
    # none and stores the object.
    bucket = get_new_bucket()
    client = get_client()
    signer = _get_s3sigv4_signer()
    signer.payload = lambda request: 'STREAMING-UNSIGNED-PAYLOAD-TRAILER'

    def put(key, trailers, crc32):
        body = ('b\r\nhello world\r\n0\r\nx-amz-meta-note:note\r\n'
                'x-amz-checksum-crc32:' + crc32 + '\r\n\r\n').encode()
        req = AWSRequest(method='PUT', url=get_config_endpoint() + '/' + bucket + '/' + key, data=body,
                         headers={'Content-Encoding': 'aws-chunked',
                                  'X-Amz-Decoded-Content-Length': '11',
                                  'X-Amz-Sdk-Checksum-Algorithm': 'CRC32',
                                  'X-Amz-Trailer': trailers})
        signer.add_auth(req)
        resp = requests.put(req.url, headers=dict(req.headers), data=body, verify=get_config_ssl_verify())
        code = ET.fromstring(resp.content).findtext('Code') if resp.content else None
        return resp.status_code, code

    lists = {
        'after': 'x-amz-meta-note, x-amz-checksum-crc32',
        'before': 'x-amz-checksum-crc32 ,x-amz-meta-note',
    }
    for where, trailers in lists.items():
        assert put('right-' + where, trailers, 'DUoRhQ==') == (200, None)
        assert client.get_object(Bucket=bucket, Key='right-' + where)['Body'].read() == b'hello world'

    # every list is tried before any is judged, so a failure names them all
    answers = {where: put('wrong-' + where, trailers, 'AAAAAA==') for where, trailers in lists.items()}
    assert answers == {where: (400, 'BadDigest') for where in lists}
    for where in lists:
        e = assert_raises(ClientError, client.head_object, Bucket=bucket, Key='wrong-' + where)
        assert _get_status(e.response) == 404

@pytest.mark.auth_aws4
@pytest.mark.checksum
@pytest.mark.fails_on_rgw
def test_sigv4_unsigned_trailer_line_ends_in_lf_crlf():
    # S3's format for a trailer has an optional LF before the CRLF that ends its
    # line, and minio-go sends it. The LF is no part of the value, so a right
    # checksum is stored and a wrong one refused, with nothing stored. RGW keeps
    # the LF in the value, which then matches no checksum.
    bucket = get_new_bucket()
    client = get_client()
    signer = _get_s3sigv4_signer()
    signer.payload = lambda request: 'STREAMING-UNSIGNED-PAYLOAD-TRAILER'

    def put(key, crc32, end):
        body = ('b\r\nhello world\r\n0\r\nx-amz-checksum-crc32:' + crc32 + end + '\r\n').encode()
        req = AWSRequest(method='PUT', url=get_config_endpoint() + '/' + bucket + '/' + key, data=body,
                         headers={'Content-Encoding': 'aws-chunked',
                                  'X-Amz-Decoded-Content-Length': '11',
                                  'X-Amz-Sdk-Checksum-Algorithm': 'CRC32',
                                  'X-Amz-Trailer': 'x-amz-checksum-crc32'})
        signer.add_auth(req)
        resp = requests.put(req.url, headers=dict(req.headers), data=body, verify=get_config_ssl_verify())
        code = ET.fromstring(resp.content).findtext('Code') if resp.content else None
        return resp.status_code, code

    assert put('crlf', 'DUoRhQ==', '\r\n') == (200, None)
    assert put('right', 'DUoRhQ==', '\n\r\n') == (200, None)
    assert client.get_object(Bucket=bucket, Key='right')['Body'].read() == b'hello world'
    assert put('wrong', 'AAAAAA==', '\n\r\n') == (400, 'BadDigest')
    e = assert_raises(ClientError, client.head_object, Bucket=bucket, Key='wrong')
    assert _get_status(e.response) == 404

@pytest.mark.auth_aws4
@pytest.mark.checksum
@pytest.mark.fails_on_rgw
def test_sigv4_signed_trailer_line_ends_in_lf_crlf():
    # S3's format for a trailer has an optional LF before the CRLF that ends its
    # line, and minio-go sends it. The trailer signature covers the name, a colon,
    # the value and one LF whether that LF is sent or not. RGW keeps the LF in the
    # value and adds another, so it computes another signature.
    import hashlib
    bucket = get_new_bucket()
    client = get_client()
    signer = _get_s3sigv4_signer()
    signer.payload = lambda request: 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER'

    def put(key, crc32, end):
        def sha256(data):
            return hashlib.sha256(data).hexdigest()

        def frame(first, final, trailer):
            return ('b\x3bchunk-signature=' + first + '\r\nhello world\r\n0\x3bchunk-signature=' + final + '\r\n'
                    'x-amz-checksum-crc32:' + crc32 + end + 'x-amz-trailer-signature:' + trailer + '\r\n\r\n').encode()

        # the request is signed over the length of a body whose signatures chain
        # from the request's own
        req = AWSRequest(method='PUT', url=get_config_endpoint() + '/' + bucket + '/' + key,
                         headers={'Content-Encoding': 'aws-chunked',
                                  'Content-Length': str(len(frame('0' * 64, '0' * 64, '0' * 64))),
                                  'X-Amz-Decoded-Content-Length': '11',
                                  'X-Amz-Sdk-Checksum-Algorithm': 'CRC32',
                                  'X-Amz-Trailer': 'x-amz-checksum-crc32'})
        signer.add_auth(req)

        def sign(algorithm, previous, *hashes):
            return signer.signature('\n'.join([algorithm, req.context['timestamp'], signer.credential_scope(req), previous, *hashes]), req)

        seed = req.headers['Authorization'].rsplit('Signature=', 1)[1]
        first = sign('AWS4-HMAC-SHA256-PAYLOAD', seed, sha256(b''), sha256(b'hello world'))
        final = sign('AWS4-HMAC-SHA256-PAYLOAD', first, sha256(b''), sha256(b''))
        trailer = sign('AWS4-HMAC-SHA256-TRAILER', final, sha256(('x-amz-checksum-crc32:' + crc32 + '\n').encode()))
        resp = requests.put(req.url, headers=dict(req.headers), data=frame(first, final, trailer), verify=get_config_ssl_verify())
        code = ET.fromstring(resp.content).findtext('Code') if resp.content else None
        return resp.status_code, code

    assert put('crlf', 'DUoRhQ==', '\r\n') == (200, None)
    assert put('right', 'DUoRhQ==', '\n\r\n') == (200, None)
    assert client.get_object(Bucket=bucket, Key='right')['Body'].read() == b'hello world'
    assert put('wrong', 'AAAAAA==', '\n\r\n') == (400, 'BadDigest')
    e = assert_raises(ClientError, client.head_object, Bucket=bucket, Key='wrong')
    assert _get_status(e.response) == 404

@pytest.mark.auth_aws4
@pytest.mark.checksum
@pytest.mark.fails_on_rgw
def test_sigv4_trailer_list_repeated_header_refused():
    # HTTP reads two X-Amz-Trailer headers as one list, while the signature
    # here covers the last alone. Serving the request would either drop the
    # checksum trailer the earlier header declares or take a name from a header
    # nobody signed, so it is refused and nothing is stored. RGW reads the last
    # header alone and stores the object, whose checksum is wrong.
    bucket = get_new_bucket()
    client = get_client()
    signer = _get_s3sigv4_signer()
    signer.payload = lambda request: 'STREAMING-UNSIGNED-PAYLOAD-TRAILER'

    def put(key, unsigned_trailers, trailers, crc32):
        body = ('b\r\nhello world\r\n0\r\nx-amz-meta-note:note\r\n'
                'x-amz-checksum-crc32:' + crc32 + '\r\n\r\n').encode()
        req = AWSRequest(method='PUT', url=get_config_endpoint() + '/' + bucket + '/' + key, data=body,
                         headers={'Content-Encoding': 'aws-chunked',
                                  'Content-Length': str(len(body)),
                                  'X-Amz-Decoded-Content-Length': '11',
                                  'X-Amz-Sdk-Checksum-Algorithm': 'CRC32',
                                  'X-Amz-Trailer': trailers})
        signer.add_auth(req)
        # http.client sends a repeated header, which requests cannot
        scheme, host, port = _x38_host_port()
        if scheme == 'https':
            import ssl
            ctx = None if get_config_ssl_verify() else ssl._create_unverified_context()
            conn = http.client.HTTPSConnection(host, port, context=ctx)
        else:
            conn = http.client.HTTPConnection(host, port)
        try:
            conn.putrequest('PUT', '/' + bucket + '/' + key, skip_accept_encoding=True)
            for value in unsigned_trailers:
                conn.putheader('X-Amz-Trailer', value)
            for k, v in req.headers.items():
                conn.putheader(k, v)
            conn.endheaders(body)
            resp = conn.getresponse()
            content = resp.read()
        finally:
            conn.close()
        return resp.status, ET.fromstring(content).findtext('Code') if content else None

    # the same request with the one header it signs is served
    assert put('once', [], 'x-amz-meta-note,x-amz-checksum-crc32', 'DUoRhQ==') == (200, None)
    assert put('twice', ['x-amz-checksum-crc32'], 'x-amz-meta-note', 'AAAAAA==') == (400, 'InvalidArgument')
    e = assert_raises(ClientError, client.head_object, Bucket=bucket, Key='twice')
    assert _get_status(e.response) == 404

@pytest.mark.auth_aws4
@pytest.mark.fails_on_aws
@pytest.mark.fails_on_rgw
def test_sigv4_preflight_repeated_trailer_header_refused():
    # A repeated X-Amz-Trailer is refused whatever the request, a signed CORS
    # preflight included, though it has no payload. RGW reads the last header
    # alone and grants the preflight.
    bucket = get_new_bucket()
    get_client().put_bucket_cors(Bucket=bucket, CORSConfiguration={
        'CORSRules': [{'AllowedMethods': ['PUT'], 'AllowedOrigins': ['example'], 'AllowedHeaders': ['*']}]})
    # a preflight is signed over the method it asks for
    req = AWSRequest(method='PUT', url=get_config_endpoint() + '/' + bucket + '/key',
                     headers={'X-Amz-Trailer': 'x-amz-checksum-crc32'})
    _get_s3sigv4_signer().add_auth(req)

    def preflight(unsigned_trailers):
        # http.client sends a repeated header, which requests cannot
        scheme, host, port = _x38_host_port()
        if scheme == 'https':
            import ssl
            ctx = None if get_config_ssl_verify() else ssl._create_unverified_context()
            conn = http.client.HTTPSConnection(host, port, context=ctx)
        else:
            conn = http.client.HTTPConnection(host, port)
        try:
            conn.putrequest('OPTIONS', '/' + bucket + '/key', skip_accept_encoding=True)
            conn.putheader('Origin', 'example')
            conn.putheader('Access-Control-Request-Method', 'PUT')
            for value in unsigned_trailers:
                conn.putheader('X-Amz-Trailer', value)
            for k, v in req.headers.items():
                conn.putheader(k, v)
            conn.endheaders()
            resp = conn.getresponse()
            content = resp.read()
        finally:
            conn.close()
        return resp.status, ET.fromstring(content).findtext('Code') if content else None

    assert preflight([]) == (200, None)
    assert preflight(['x-amz-checksum-crc32']) == (400, 'InvalidArgument')

@pytest.mark.auth_aws4
def test_sigv4_xgoog_signed():
    signer = _get_s3sigv4_signer()
    req = AWSRequest(
        method="GET",
        url=get_config_endpoint() + "/",
        headers={"x-goog-benevolent": "good-header"},
    )
    signer.add_auth(req)
    assert req.url is not None
    resp = requests.get(req.url, headers=dict(req.headers), verify=get_config_ssl_verify())
    assert(resp.status_code == 200)

@pytest.mark.auth_aws4
def test_sigv4_presigned_xamz_bad():
    signer = _get_s3sigv4_query_signer()
    req = AWSRequest(method="GET", url=get_config_endpoint() + "/")
    signer.add_auth(req)
    resp = requests.get(req.url, headers={'x-amz-malevolent': 'evil-header'})
    assert(resp.status_code == 403)

@pytest.mark.auth_aws4
def test_sigv4_presigned_contenttype_unsigned():
    # A presigned URL only signs `host`, so any uploader that sends its own
    # content-type sends it unsigned. Of course every browser does this, so
    # thats the most common S3 upload shape in the wild and it has to work.
    signer = _get_s3sigv4_query_signer()
    req = AWSRequest(method="GET", url=get_config_endpoint() + "/")
    signer.add_auth(req)
    resp = requests.get(req.url, headers={'content-type': 'application/octet-stream'},
                        verify=get_config_ssl_verify())
    assert(resp.status_code == 200)

@pytest.mark.auth_aws4
def test_sigv4_presigned_contenttype_plus_xamz_bad():
    # ...but an unsigned x-amz- header sitting alongside an unsigned
    # content-type still has to be rejected. Thats the combination a careless
    # relaxation of the header checks would let slip through.
    signer = _get_s3sigv4_query_signer()
    req = AWSRequest(method="GET", url=get_config_endpoint() + "/")
    signer.add_auth(req)
    resp = requests.get(req.url, headers={'content-type': 'application/octet-stream',
                                          'x-amz-malevolent': 'evil-header'},
                        verify=get_config_ssl_verify())
    assert(resp.status_code == 403)

@pytest.mark.auth_aws4
def test_sigv4_presigned_good():
    signer = _get_s3sigv4_query_signer()
    req = AWSRequest(method="GET", url=get_config_endpoint() + "/")
    signer.add_auth(req)
    resp = requests.get(req.url)
    assert(resp.status_code == 200)

@pytest.mark.auth_aws4
def test_sigv4_presigned_put_xgoog_meta_unsigned():
    # RGW files an X-Goog- header under its x-amz- name, so an unsigned
    # X-Goog-Meta-Foo on a presigned PUT would store user metadata the URL's
    # signer never named. A server may refuse the request, or take the header
    # for an ordinary one, as S3 does, and store the object without it; either
    # way no metadata comes of the unsigned header.
    bucket = get_new_bucket()
    key = 'foo'
    signer = _get_s3sigv4_query_signer()
    req = AWSRequest(method="PUT", url=get_config_endpoint() + "/" + bucket + "/" + key)
    signer.add_auth(req)
    resp = requests.put(req.url, data=b'bar', headers={'X-Goog-Meta-Foo': 'evil-header'},
                        verify=get_config_ssl_verify())
    client = get_client()
    if resp.status_code == 403:
        e = assert_raises(ClientError, client.head_object, Bucket=bucket, Key=key)
        assert(_get_status(e.response) == 404)
    else:
        assert(resp.status_code == 200)
        assert(client.head_object(Bucket=bucket, Key=key)['Metadata'] == {})

    # the same URL without the unsigned header is accepted
    resp = requests.put(req.url, data=b'bar', verify=get_config_ssl_verify())
    assert(resp.status_code == 200)
    assert(client.head_object(Bucket=bucket, Key=key)['Metadata'] == {})

@pytest.mark.auth_aws2
def test_sigv2_signed_copy_source_moved_to_xgoog():
    # The SigV2 string to sign names an X-Goog- header by its x-amz- name,
    # but RGW reads the copy source from X-Amz-Copy-Source alone. So a signed
    # X-Amz-Copy-Source resent as X-Goog-Copy-Source keeps its signature and
    # drops the copy, turning the CopyObject into a PutObject of the empty
    # body. It has to be refused.
    bucket = get_new_bucket()
    client = get_client()
    client.put_object(Bucket=bucket, Key='src', Body=b'source')
    creds = Credentials(access_key=get_main_aws_access_key(), secret_key=get_main_aws_secret_key())
    req = AWSRequest(method='PUT', url=get_config_endpoint() + '/' + bucket + '/dst',
                     headers={'X-Amz-Copy-Source': bucket + '/src'})
    HmacV1Auth(credentials=creds).add_auth(req)
    moved = dict(req.headers)
    moved['X-Goog-Copy-Source'] = moved.pop('X-Amz-Copy-Source')
    resp = requests.put(req.url, headers=moved, verify=get_config_ssl_verify())
    assert(resp.status_code == 403)
    e = assert_raises(ClientError, client.head_object, Bucket=bucket, Key='dst')
    assert(_get_status(e.response) == 404)

    # the same signature with the header as signed copies the source
    resp = requests.put(req.url, headers=dict(req.headers), verify=get_config_ssl_verify())
    assert(resp.status_code == 200)
    assert(client.get_object(Bucket=bucket, Key='dst')['Body'].read() == b'source')

@pytest.mark.auth_aws2
def test_sigv2_presigned_multipart_meta_moved_to_query():
    # The SigV2 string to sign of a presigned URL writes the query's
    # x-amz-meta-* lines straight after the headers', so one signature holds
    # with a signed X-Amz-Meta-Foo sent as a header or moved into the query,
    # where HmacV1QueryAuth puts it. Both forms must mean the same, but RGW's
    # CreateMultipartUpload reads its metadata from the headers alone.
    bucket = get_new_bucket()
    client = get_client()
    creds = Credentials(access_key=get_main_aws_access_key(), secret_key=get_main_aws_secret_key())
    for key, as_header in (('query', False), ('header', True)):
        req = AWSRequest(method='POST', url=get_config_endpoint() + '/' + bucket + '/' + key + '?uploads',
                         headers={'X-Amz-Meta-Foo': 'bar'})
        HmacV1QueryAuth(credentials=creds, expires=3600).add_auth(req)
        url = req.url
        headers = {}
        if as_header:
            parts = urlsplit(url)
            query = '&'.join(p for p in parts.query.split('&') if not p.startswith('x-amz-meta-foo='))
            url = parts._replace(query=query).geturl()
            headers = {'X-Amz-Meta-Foo': 'bar'}
        assert(('x-amz-meta-foo=bar' in url) != as_header)
        resp = requests.post(url, headers=headers, verify=get_config_ssl_verify())
        assert(resp.status_code == 200)
        upload_id = ET.fromstring(resp.content).find('{http://s3.amazonaws.com/doc/2006-03-01/}UploadId').text
        part = client.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=b'data')
        client.complete_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id,
                                         MultipartUpload={'Parts': [{'ETag': part['ETag'], 'PartNumber': 1}]})
        assert(client.head_object(Bucket=bucket, Key=key)['Metadata'] == {'foo': 'bar'})

@pytest.mark.auth_aws2
def test_sigv2_presigned_copy_replace_meta_in_query():
    # A presigned URL carries the metadata it signs in its query, which the
    # SigV2 string to sign writes after the headers' x-amz-* lines. A
    # CopyObject that replaces its metadata must store metadata so signed as
    # it stores metadata signed as a header, but RGW's CopyObject reads its
    # metadata from the headers alone. The copy's own directive sorts after
    # x-amz-meta-foo, so here the two forms sign different strings.
    bucket = get_new_bucket()
    client = get_client()
    client.put_object(Bucket=bucket, Key='src', Body=b'source', Metadata={'old': 'x'})
    signer = HmacV1Auth(credentials=Credentials(access_key=get_main_aws_access_key(),
                                                secret_key=get_main_aws_secret_key()))
    expires = str(int(time.time()) + 3600)
    copy = {'X-Amz-Copy-Source': bucket + '/src', 'X-Amz-Metadata-Directive': 'REPLACE'}
    for key, amz, query in (
            ('query', 'x-amz-copy-source:{b}/src\nx-amz-metadata-directive:REPLACE\nx-amz-meta-foo:bar\n',
             {'x-amz-meta-foo': 'bar'}),
            ('header', 'x-amz-copy-source:{b}/src\nx-amz-meta-foo:bar\nx-amz-metadata-directive:REPLACE\n', {})):
        string_to_sign = 'PUT\n\n\n' + expires + '\n' + amz.format(b=bucket) + '/' + bucket + '/' + key
        query.update({'AWSAccessKeyId': get_main_aws_access_key(), 'Expires': expires,
                      'Signature': signer.sign_string(string_to_sign)})
        headers = dict(copy)
        if key == 'header':
            headers['X-Amz-Meta-Foo'] = 'bar'
        resp = requests.put(get_config_endpoint() + '/' + bucket + '/' + key + '?' + urlencode(query),
                            headers=headers, verify=get_config_ssl_verify())
        assert(resp.status_code == 200)
        assert(client.head_object(Bucket=bucket, Key=key)['Metadata'] == {'foo': 'bar'})

@pytest.mark.auth_aws2
def test_sigv2_presigned_meta_lines_packed_into_one_query_value():
    # The SigV2 string to sign writes each query x-amz-meta-* line as
    # name:value and a newline, unescaped, after url-decoding it, so one
    # parameter whose value holds %0A signs as the several lines it spells:
    # x-amz-meta-a=1%0Ax-amz-meta-b:2 signs as the two lines a presigned PUT
    # with both names signs, yet stores one attr. It has to be refused.
    bucket = get_new_bucket()
    client = get_client()
    creds = Credentials(access_key=get_main_aws_access_key(), secret_key=get_main_aws_secret_key())
    req = AWSRequest(method='PUT', url=get_config_endpoint() + '/' + bucket + '/key',
                     headers={'X-Amz-Meta-A': '1', 'X-Amz-Meta-B': '2'})
    HmacV1QueryAuth(credentials=creds, expires=3600).add_auth(req)
    parts = urlsplit(req.url)
    params = parts.query.split('&')
    assert('x-amz-meta-a=1' in params and 'x-amz-meta-b=2' in params)
    packed = ['x-amz-meta-a=1%0Ax-amz-meta-b%3A2' if p == 'x-amz-meta-a=1' else p
              for p in params if p != 'x-amz-meta-b=2']
    resp = requests.put(parts._replace(query='&'.join(packed)).geturl(), data=b'packed',
                        verify=get_config_ssl_verify())
    assert(resp.status_code == 403)
    e = assert_raises(ClientError, client.head_object, Bucket=bucket, Key='key')
    assert(_get_status(e.response) == 404)

    # the URL as signed stores both attrs
    resp = requests.put(req.url, data=b'signed', verify=get_config_ssl_verify())
    assert(resp.status_code == 200)
    assert(client.head_object(Bucket=bucket, Key='key')['Metadata'] == {'a': '1', 'b': '2'})

@pytest.mark.auth_aws2
def test_sigv2_presigned_meta_name_with_colon():
    # A query x-amz-meta-* line is name:value, so a colon in the name moves
    # the boundary: the name x-amz-meta-a:x with the value y signs as
    # x-amz-meta-a with the value x:y, yet names another attr. No header name
    # holds a colon. It has to be refused.
    bucket = get_new_bucket()
    client = get_client()
    creds = Credentials(access_key=get_main_aws_access_key(), secret_key=get_main_aws_secret_key())
    req = AWSRequest(method='PUT', url=get_config_endpoint() + '/' + bucket + '/key',
                     headers={'X-Amz-Meta-A': 'x:y'})
    HmacV1QueryAuth(credentials=creds, expires=3600).add_auth(req)
    parts = urlsplit(req.url)
    params = parts.query.split('&')
    assert('x-amz-meta-a=x%3Ay' in params)
    moved = ['x-amz-meta-a%3Ax=y' if p == 'x-amz-meta-a=x%3Ay' else p for p in params]
    resp = requests.put(parts._replace(query='&'.join(moved)).geturl(), data=b'moved',
                        verify=get_config_ssl_verify())
    assert(resp.status_code == 403)
    e = assert_raises(ClientError, client.head_object, Bucket=bucket, Key='key')
    assert(_get_status(e.response) == 404)

    # the URL as signed stores the value with its colon
    resp = requests.put(req.url, data=b'signed', verify=get_config_ssl_verify())
    assert(resp.status_code == 200)
    assert(client.head_object(Bucket=bucket, Key='key')['Metadata'] == {'a': 'x:y'})

@pytest.mark.auth_aws2
def test_sigv2_presigned_copy_source_moved_to_expires():
    # A presigned URL's Expires is the SigV2 date line, written as sent, and
    # its expiry is read with atoll, which stops at the first non-digit. So a
    # signed X-Amz-Copy-Source line resent inside Expires, after %0A, keeps
    # the signature and drops the copy, turning the CopyObject into a
    # PutObject of the request's body. It has to be refused.
    bucket = get_new_bucket()
    client = get_client()
    client.put_object(Bucket=bucket, Key='src', Body=b'source')
    signer = HmacV1Auth(credentials=Credentials(access_key=get_main_aws_access_key(),
                                                secret_key=get_main_aws_secret_key()))
    expires = str(int(time.time()) + 3600)
    signature = signer.sign_string('PUT\n\n\n' + expires + '\nx-amz-copy-source:' + bucket + '/src\n/' + bucket + '/dst')
    url = get_config_endpoint() + '/' + bucket + '/dst?AWSAccessKeyId=' + get_main_aws_access_key()
    sig = '&' + urlencode({'Signature': signature})
    resp = requests.put(url + '&Expires=' + expires + '%0Ax-amz-copy-source%3A' + bucket + '%2Fsrc' + sig,
                        verify=get_config_ssl_verify())
    assert(resp.status_code == 403)
    e = assert_raises(ClientError, client.head_object, Bucket=bucket, Key='dst')
    assert(_get_status(e.response) == 404)

    # the same signature with the header as signed copies the source
    resp = requests.put(url + '&Expires=' + expires + sig, headers={'X-Amz-Copy-Source': bucket + '/src'},
                        verify=get_config_ssl_verify())
    assert(resp.status_code == 200)
    assert(client.get_object(Bucket=bucket, Key='dst')['Body'].read() == b'source')

@pytest.mark.auth_aws2
def test_sigv2_presigned_upload_part_with_upload_id_packed_into_part_number():
    # The SigV2 canonical resource joins the signed sub-resources with '&'
    # and writes each url-decoded value unescaped, so partNumber=1%26uploadId%3DU
    # signs as an UploadPart's partNumber=1&uploadId=U while it names no
    # upload. It must not be served as a PutObject of the part's body.
    bucket = get_new_bucket()
    client = get_client()
    upload_id = client.create_multipart_upload(Bucket=bucket, Key='key')['UploadId']
    creds = Credentials(access_key=get_main_aws_access_key(), secret_key=get_main_aws_secret_key())
    req = AWSRequest(method='PUT', url=get_config_endpoint() + '/' + bucket + '/key?' +
                     urlencode({'partNumber': '1', 'uploadId': upload_id}))
    HmacV1QueryAuth(credentials=creds, expires=3600).add_auth(req)
    parts = urlsplit(req.url)
    pair = urlencode({'partNumber': '1', 'uploadId': upload_id})
    assert(parts.query.startswith(pair + '&'))
    packed = urlencode({'partNumber': '1&uploadId=' + upload_id}) + parts.query[len(pair):]
    resp = requests.put(parts._replace(query=packed).geturl(), data=b'packed', verify=get_config_ssl_verify())
    assert(resp.status_code in (400, 403))
    e = assert_raises(ClientError, client.head_object, Bucket=bucket, Key='key')
    assert(_get_status(e.response) == 404)

    # the URL as signed uploads the part
    resp = requests.put(req.url, data=b'part', verify=get_config_ssl_verify())
    assert(resp.status_code == 200)
    client.complete_multipart_upload(Bucket=bucket, Key='key', UploadId=upload_id,
                                     MultipartUpload={'Parts': [{'ETag': resp.headers['ETag'], 'PartNumber': 1}]})
    assert(client.get_object(Bucket=bucket, Key='key')['Body'].read() == b'part')

@pytest.mark.auth_aws2
@pytest.mark.fails_on_rgw
def test_sigv2_policy_behind_admin_subresource():
    # SigV2 signs the policy sub-resource, but RGW's canonical resource leaves
    # it out when one of eight other names, its admin API's sub-resources,
    # stands before it in the query, while the bucket's handler serves policy
    # wherever it stands. So a signature over the bucket alone covers a GET of
    # its policy. It has to be refused, and the signature HmacV1Auth makes,
    # which names policy, taken.
    bucket = get_new_bucket()
    policy = ('{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*",'
              '"Action":"s3:GetBucketLocation","Resource":"arn:aws:s3:::' + bucket + '"}]}')
    get_client().put_bucket_policy(Bucket=bucket, Policy=policy)
    signer = HmacV1Auth(credentials=Credentials(access_key=get_main_aws_access_key(),
                                                secret_key=get_main_aws_secret_key()))

    def get(route, query, resource):
        # the answer to a GET of query with a signature over resource
        url = get_config_endpoint() + '/' + bucket + '?' + query
        headers = {}
        if route == 'header':
            headers['Date'] = formatdate(usegmt=True)
            signature = signer.sign_string('GET\n\n\n' + headers['Date'] + '\n' + resource)
            headers['Authorization'] = 'AWS ' + get_main_aws_access_key() + ':' + signature
        else:
            expires = str(int(time.time()) + 3600)
            signature = signer.sign_string('GET\n\n\n' + expires + '\n' + resource)
            url += '&' + urlencode({'AWSAccessKeyId': get_main_aws_access_key(), 'Expires': expires,
                                    'Signature': signature})
        resp = requests.get(url, headers=headers, verify=get_config_ssl_verify())
        if resp.status_code != 200:
            return resp.status_code, ET.fromstring(resp.content).findtext('Code')
        return resp.status_code, resp.text

    unsigned, signed = '/' + bucket, '/' + bucket + '?policy'
    refused = (403, 'SignatureDoesNotMatch')
    wrong = {}
    for route in ('header', 'presigned'):
        assert get(route, 'policy', signed) == (200, policy), route
        assert get(route, 'policy', unsigned) == refused, route
        for name in ('subuser', 'key', 'caps', 'index', 'quota', 'list', 'object', 'sync'):
            assert get(route, 'policy&' + name, signed) == (200, policy), (route, name)
            for resource, want in ((unsigned, refused), (signed, (200, policy))):
                answer = get(route, name + '&policy', resource)
                if answer != want:
                    wrong[route, name, resource] = answer
    # every query is sent before any is judged, so a failure names them all
    assert wrong == {}

@pytest.mark.auth_aws2
def test_sigv2_header_put_unsigned_meta_in_query():
    # A SigV2 request signed in its Authorization header signs no query
    # parameter but the sub-resources, yet RGW's PutObject merges the query's
    # x-amz-meta-* into the object's metadata on every route. So a signed
    # PutObject resent with ?x-amz-meta-x=1 keeps its signature and gains
    # metadata its signer never signed. It must not be stored.
    bucket = get_new_bucket()
    client = get_client()
    creds = Credentials(access_key=get_main_aws_access_key(), secret_key=get_main_aws_secret_key())
    req = AWSRequest(method='PUT', url=get_config_endpoint() + '/' + bucket + '/key',
                     headers={'X-Amz-Meta-Foo': 'bar'}, data=b'body')
    HmacV1Auth(credentials=creds).add_auth(req)
    resp = requests.put(req.url + '?x-amz-meta-x=1', headers=dict(req.headers), data=b'body',
                        verify=get_config_ssl_verify())
    assert(resp.status_code == 200)
    assert(client.head_object(Bucket=bucket, Key='key')['Metadata'] == {'foo': 'bar'})


# ---------------------------------------------------------------------------
# X38: a signed request moved into an absolute-form request target must not be
# served as a different operation than the one it was signed for.
#
# The operation, bucket and key are derived from the request target, and a
# signature covers the path and query the server splits from that target. If a
# server takes the path from an absolute-form target's *query* instead of its
# path, a request signed for GetObject on bucket/key can be served as
# ListBuckets / GetBucketPolicy / GetObjectAcl / GetObjectTagging / GetUsage --
# a signature minted for one op replayed as another.
#
# These tests send the target verbatim with http.client (requests rewrites an
# absolute-form target to origin-form) and assert the security PROPERTY, not a
# status code: the response is an error, or it is the signed object's own body;
# it is never a listing, ACL, tagging, policy, location or usage document.
# ---------------------------------------------------------------------------

_X38_CANARY = b'x38-canary-object-body'

# Root elements / markers of the "other op" documents a re-target could select.
_X38_OTHER_OP_MARKERS = [
    b'<ListAllMyBucketsResult',   # ListBuckets
    b'<ListBucketResult',         # ListObjects
    b'<AccessControlPolicy',      # Get{Object,Bucket}Acl
    b'<Tagging',                  # Get{Object,Bucket}Tagging
    b'<Usage',                    # GetUsage (admin)
    b'<LocationConstraint',       # GetBucketLocation
    b'"Statement"',               # GetBucketPolicy (JSON)
]


def _x38_host_port():
    parts = urlsplit(get_config_endpoint())
    return parts.scheme, parts.hostname, (parts.port or (443 if parts.scheme == 'https' else 80))


def _x38_make_object():
    """Create a bucket + object with a distinctive canary body. Returns (bucket, key)."""
    bucket = get_new_bucket()
    client = get_client()
    key = 'x38/target'
    client.put_object(Bucket=bucket, Key=key, Body=_X38_CANARY)
    return bucket, key


def _x38_sigv4_presigned(bucket, key):
    signer = _get_s3sigv4_query_signer()
    req = AWSRequest(method='GET', url=get_config_endpoint() + '/' + bucket + '/' + key)
    signer.add_auth(req)
    return urlsplit(req.url).query, {}


def _x38_sigv4_header(bucket, key):
    signer = _get_s3sigv4_signer()
    req = AWSRequest(method='GET', url=get_config_endpoint() + '/' + bucket + '/' + key)
    signer.add_auth(req)
    return '', dict(req.headers)


def _x38_sigv2_presigned(bucket, key):
    creds = Credentials(access_key=get_main_aws_access_key(), secret_key=get_main_aws_secret_key())
    signer = HmacV1QueryAuth(credentials=creds, expires=100000)
    req = AWSRequest(method='GET', url=get_config_endpoint() + '/' + bucket + '/' + key)
    signer.add_auth(req)
    return urlsplit(req.url).query, {}


def _x38_sigv2_header(bucket, key):
    creds = Credentials(access_key=get_main_aws_access_key(), secret_key=get_main_aws_secret_key())
    signer = HmacV1Auth(credentials=creds)
    req = AWSRequest(method='GET', url=get_config_endpoint() + '/' + bucket + '/' + key)
    signer.add_auth(req)
    return '', dict(req.headers)


_X38_FORMS = {
    'sigv4_presigned': _x38_sigv4_presigned,
    'sigv2_presigned': _x38_sigv2_presigned,
    'sigv4_header': _x38_sigv4_header,
    'sigv2_header': _x38_sigv2_header,
}


def _x38_send(target, headers):
    """Send GET <target> verbatim (absolute-form) and return (status, body)."""
    scheme, host, port = _x38_host_port()
    if scheme == 'https':
        import ssl
        ctx = None if get_config_ssl_verify() else ssl._create_unverified_context()
        conn = http.client.HTTPSConnection(host, port, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port)
    try:
        conn.putrequest('GET', target, skip_host=True, skip_accept_encoding=True)
        conn.putheader('Host', host)
        for k, v in headers.items():
            if k.lower() == 'host':
                continue
            conn.putheader(k, v)
        conn.endheaders()
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def _x38_assert_property(status, body):
    """Error, or the signed object's own body -- never another op's document."""
    if status >= 400:
        return
    for marker in _X38_OTHER_OP_MARKERS:
        assert marker not in body, \
            f'retarget served a different-op document (status {status}, marker {marker!r}): {body[:200]!r}'
    assert body == _X38_CANARY, \
        f'retarget served a non-error, non-object body (status {status}): {body[:200]!r}'


@pytest.mark.auth_common
@pytest.mark.parametrize('form', list(_X38_FORMS))
@pytest.mark.parametrize('lead', ['acl', 'policy', 'tagging', 'versioning', 'usage'])
def test_x38_retarget_path_in_query_after_subresource(form, lead):
    # The signed path /bucket/key is hidden in the query behind an unsigned
    # sub-resource that would otherwise select a different op.
    bucket, key = _x38_make_object()
    _, host, _ = _x38_host_port()
    query, headers = _X38_FORMS[form](bucket, key)
    sep = '?' if query else ''
    target = 'http://%s?%s&x/%s/%s%s%s' % (host, lead, bucket, key, sep, query)
    status, body = _x38_send(target, headers)
    _x38_assert_property(status, body)


@pytest.mark.auth_common
@pytest.mark.parametrize('form', list(_X38_FORMS))
def test_x38_retarget_path_in_query_bare(form):
    # Path in the query with no leading sub-resource; read as an empty path it
    # would select ListBuckets.
    bucket, key = _x38_make_object()
    _, host, _ = _x38_host_port()
    query, headers = _X38_FORMS[form](bucket, key)
    sep = '?' if query else ''
    target = 'http://%s?/%s/%s%s%s' % (host, bucket, key, sep, query)
    status, body = _x38_send(target, headers)
    _x38_assert_property(status, body)


@pytest.mark.auth_common
@pytest.mark.parametrize('form', list(_X38_FORMS))
def test_x38_retarget_bad_percent_escape_in_path(form):
    # A malformed percent-escape in the query-hidden path must not be
    # emptied/truncated into a different op.
    bucket, key = _x38_make_object()
    _, host, _ = _x38_host_port()
    query, headers = _X38_FORMS[form](bucket, key)
    sep = '?' if query else ''
    target = 'http://%s?x/%s/%s%%zz%s%s' % (host, bucket, key, sep, query)
    status, body = _x38_send(target, headers)
    _x38_assert_property(status, body)


@pytest.mark.auth_common
@pytest.mark.fails_on_rgw
def test_query_signature_and_arguments_disagree():
    # SigV4's canonical query splits a token at its first '=' and url-decodes
    # the name and the value apart, while RGWHTTPArgs::parse url-decodes the
    # token whole and splits what that gives. A query the two read differently
    # would be served on arguments its signature does not cover, so it is
    # refused, whoever sends it. Each query below is sent on every signing
    # route, with a signature that is good for its canonical form.
    bucket, key = _x38_make_object()
    get_client().put_object_acl(Bucket=bucket, Key=key, ACL='public-read')
    path = '/' + bucket + '/' + key
    scheme, host, _ = _x38_host_port()
    url = scheme + '://' + host + path
    creds = Credentials(access_key=get_main_aws_access_key(), secret_key=get_main_aws_secret_key())

    def signed(route, canonical):
        # what the route adds to the query, and its headers
        if route == 'anonymous':
            return [], {}
        signer, query = {
            'sigv4_header': (_get_s3sigv4_signer(), canonical),
            'sigv4_presigned': (_get_s3sigv4_query_signer(), canonical),
            # SigV2 signs none of the arguments sent here
            'sigv2_header': (HmacV1Auth(credentials=creds), ''),
            'sigv2_presigned': (HmacV1QueryAuth(credentials=creds, expires=3600), ''),
        }[route]
        req = AWSRequest(method='GET', url=url + ('?' + query if query else ''))
        signer.add_auth(req)
        if route.endswith('header'):
            return [], dict(req.headers)
        names = ('X-Amz-Algorithm', 'X-Amz-Credential', 'X-Amz-Date', 'X-Amz-Expires', 'X-Amz-SignedHeaders',
                 'X-Amz-Signature', 'AWSAccessKeyId', 'Expires', 'Signature')
        return [p for p in urlsplit(req.url).query.split('&') if p.split('=')[0] in names], {}

    def get(route, sent, canonical):
        added, headers = signed(route, canonical)
        return _x38_send(path + '?' + '&'.join([sent] + added), headers)

    # a query as sent, and one with its canonical form, which botocore signs
    queries = {
        'percent ends value': ('x=%', 'x='),
        'one hex digit ends value': ('x=%4', 'x='),
        'bad hex digit in value': ('x=%zz', 'x='),
        'one hex digit ends name': ('x%4=1', 'x=1'),
        'escaped = before a raw one': ('x%3Dy=1', 'x%3Dy=1'),
        'escaped = alone': ('x%3Dy', 'x%3Dy='),
        'leading ?': ('?x=1', '%3Fx=1'),
        'two spellings of an x-amz- name': ('x-amz-z=2&X-Amz-Z=1', 'X-Amz-Z=1&x-amz-z=2'),
        'unfolded signature name': ('X-AMZ-SIGNATURE=1', 'X-AMZ-SIGNATURE=1'),
        'nameless value and empty token': ('=x&&y=1', '=x&y=1'),
    }
    answers = {}
    for route in ['sigv4_header', 'sigv4_presigned', 'sigv2_header', 'sigv2_presigned', 'anonymous']:
        # a query both read alike is served
        assert get(route, 'x=a%3Db', 'x=a%3Db') == (200, _X38_CANARY), route
        for name, (sent, canonical) in queries.items():
            if route == 'sigv4_presigned' and name == 'unfolded signature name':
                # a presigned request's canonical query leaves it out in any case
                canonical = ''
            answers[route, name] = get(route, sent, canonical)[0]
    # every query is sent before any is judged, so a failure names them all
    assert {k: status for k, status in answers.items() if status != 400} == {}


@pytest.mark.auth_aws4
@pytest.mark.fails_on_rgw
def test_sigv4_signed_copy_source_with_double_space():
    # SigV4's canonical headers shorten a run of spaces in a value to one
    # space, so the copy sources '/bucket/a b' and '/bucket/a  b' have one
    # signature and name two keys. A signature must fix the key a copy reads,
    # so the raw double space is refused. Percent-encoded, as S3 documents the
    # header, each source has a signature of its own and is served.
    bucket = get_new_bucket()
    client = get_client()
    one, two = b'the key with one space', b'the key with two spaces'
    client.put_object(Bucket=bucket, Key='a b', Body=one)
    client.put_object(Bucket=bucket, Key='a  b', Body=two)

    def copy(dst, signed, sent):
        # the answer to a copy signed for one source and sent with another,
        # and what the copy wrote
        url = '%s/%s/%s' % (get_config_endpoint(), bucket, dst)
        req = AWSRequest(method='PUT', url=url, headers={'x-amz-copy-source': '/' + bucket + '/' + signed})
        _get_s3sigv4_signer().add_auth(req)
        headers = dict(req.headers)
        headers['x-amz-copy-source'] = '/' + bucket + '/' + sent
        resp = requests.put(url, headers=headers, verify=get_config_ssl_verify())
        if resp.status_code != 200:
            return resp.status_code, ET.fromstring(resp.content).findtext('Code')
        return resp.status_code, client.get_object(Bucket=bucket, Key=dst)['Body'].read()

    assert copy('raw-one', 'a b', 'a b') == (200, one)
    assert copy('encoded-one', 'a%20b', 'a%20b') == (200, one)
    assert copy('encoded-two', 'a%20%20b', 'a%20%20b') == (200, two)
    assert copy('encoded-swapped', 'a%20b', 'a%20%20b') == (403, 'SignatureDoesNotMatch')

    # both are sent before either is judged, so a failure names them both
    answers = {
        'signed with one space, sent with two': copy('swapped', 'a b', 'a  b'),
        'signed and sent with two': copy('raw-two', 'a  b', 'a  b'),
    }
    assert {k: v for k, v in answers.items() if v != (400, 'InvalidArgument')} == {}


def test_put_object_if_none_match_star_blank_continuation_line():
    # White space at the end of a header's value is no part of it, on a
    # continuation line too (RFC 9110, section 5.5, and RFC 9112, section 5.2),
    # so 'If-None-Match: *' followed by a blank one still finds the object
    # there, however the request is signed.
    bucket = get_new_bucket()
    client = get_client()
    client.put_object(Bucket=bucket, Key='foo', Body=b'one')
    client.put_bucket_acl(Bucket=bucket, ACL='public-read-write')
    url = '%s/%s/foo' % (get_config_endpoint(), bucket)
    scheme, host, port = _x38_host_port()
    creds = Credentials(access_key=get_main_aws_access_key(), secret_key=get_main_aws_secret_key())

    def put(route, value):
        # the answer to a PUT that sends value, and what the key then holds
        signed = {'If-None-Match': '*'} if route == 'sigv4' else {}
        req = AWSRequest(method='PUT', url=url, headers=signed, data=b'two')
        if route.startswith('sigv4'):
            _get_s3sigv4_signer().add_auth(req)
        elif route == 'sigv2':
            HmacV1Auth(credentials=creds).add_auth(req)
        headers = dict(req.headers)
        headers['If-None-Match'] = value
        if scheme == 'https':
            import ssl
            ctx = None if get_config_ssl_verify() else ssl._create_unverified_context()
            conn = http.client.HTTPSConnection(host, port, context=ctx)
        else:
            conn = http.client.HTTPConnection(host, port)
        try:
            # requests refuses a value that holds a line break
            conn.request('PUT', urlsplit(url).path, body=b'two', headers=headers)
            resp = conn.getresponse()
            resp.read()
        finally:
            conn.close()
        return resp.status, client.get_object(Bucket=bucket, Key='foo')['Body'].read()

    answers = {}
    for route in ['sigv4', 'sigv4, header unsigned', 'sigv2', 'anonymous']:
        for value in ['*', '*\r\n ', '*\r\n\t', '*\r\n \r\n \t']:
            answers[route, value] = put(route, value)
            client.put_object(Bucket=bucket, Key='foo', Body=b'one')
    # every request is sent before any is judged, so a failure names them all
    assert {k: v for k, v in answers.items() if v != (412, b'one')} == {}

@pytest.mark.auth_aws4
@pytest.mark.checksum
@pytest.mark.fails_on_rgw
def test_sigv4_streamed_upload_without_decoded_length():
    # An aws-chunked body sent with a chunked transfer encoding need not say
    # how long its data is, which an SDK given a pipe cannot. It is then as long
    # as its chunks, and only its last chunk shows that it is whole: one that
    # ends sooner, or whose trailer is wrong or gone, stores nothing. RGW
    # refuses them all.
    # https://tracker.ceph.com/issues/71183
    bucket = get_new_bucket()
    client = get_client()
    signer = _get_s3sigv4_signer()
    signer.payload = lambda request: 'STREAMING-UNSIGNED-PAYLOAD-TRAILER'

    def put(key, body, params=''):
        req = AWSRequest(method='PUT', url=get_config_endpoint() + '/' + bucket + '/' + key + params,
                         headers={'Content-Encoding': 'aws-chunked',
                                  'X-Amz-Sdk-Checksum-Algorithm': 'CRC32',
                                  'X-Amz-Trailer': 'x-amz-checksum-crc32'})
        signer.add_auth(req)
        # requests sends an iterator with a chunked transfer encoding
        resp = requests.put(req.url, headers=dict(req.headers), data=iter([body]), verify=get_config_ssl_verify())
        return resp.status_code

    whole = b'6\r\nhello \r\n5\r\nworld\r\n0\r\nx-amz-checksum-crc32:DUoRhQ==\r\n\r\n'
    assert put('whole', whole) == 200
    assert client.get_object(Bucket=bucket, Key='whole')['Body'].read() == b'hello world'

    upload_id = client.create_multipart_upload(Bucket=bucket, Key='parts')['UploadId']
    assert put('parts', whole, '?partNumber=1&uploadId=' + upload_id) == 200
    parts = client.list_parts(Bucket=bucket, Key='parts', UploadId=upload_id)['Parts']
    assert [(p['PartNumber'], p['Size']) for p in parts] == [(1, 11)]
    client.abort_multipart_upload(Bucket=bucket, Key='parts', UploadId=upload_id)

    refused = {
        'in-a-chunk': b'6\r\nhello \r\n5\r\nwor',
        'between-chunks': b'6\r\nhello \r\n',
        'before-the-last-chunk': b'6\r\nhello \r\n5\r\nworld\r\n',
        'without-its-trailer': b'6\r\nhello \r\n5\r\nworld\r\n0\r\n\r\n',
        'wrong-trailer': whole.replace(b'DUoRhQ==', b'AAAAAA=='),
    }
    # every body is tried before any is judged, so a failure names them all
    answers = {key: put(key, body) for key, body in refused.items()}
    assert answers == {key: 400 for key in refused}
    for key in refused:
        e = assert_raises(ClientError, client.head_object, Bucket=bucket, Key=key)
        assert _get_status(e.response) == 404

@pytest.mark.auth_aws4
@pytest.mark.fails_on_rgw
def test_sigv4_delete_with_chunked_transfer_encoding():
    # A DELETE sent with a chunked transfer encoding is one with a body as far as
    # its headers tell, so its signature holds that body to a hash. The empty
    # body's is served and any other deletes nothing. RGW answers both 501.
    # https://tracker.ceph.com/issues/71607
    bucket = get_new_bucket()
    client = get_client()
    client.put_object(Bucket=bucket, Key='key', Body=b'data')

    def delete(payload_hash):
        signer = _get_s3sigv4_signer()
        signer.payload = lambda request: payload_hash
        req = AWSRequest(method='DELETE', url=get_config_endpoint() + '/' + bucket + '/key')
        signer.add_auth(req)
        # requests sends an iterator with a chunked transfer encoding
        resp = requests.delete(req.url, headers=dict(req.headers), data=iter([]), verify=get_config_ssl_verify())
        code = ET.fromstring(resp.content).findtext('Code') if resp.content else None
        return resp.status_code, code

    # sha256 of b'hello'
    assert delete('2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824') == (400, 'XAmzContentSHA256Mismatch')
    assert client.get_object(Bucket=bucket, Key='key')['Body'].read() == b'data'
    # sha256 of no bytes
    assert delete('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855') == (204, None)
    e = assert_raises(ClientError, client.head_object, Bucket=bucket, Key='key')
    assert _get_status(e.response) == 404

@pytest.mark.auth_aws4
@pytest.mark.checksum
def test_sigv4_empty_chunked_upload_with_chunked_transfer_encoding():
    # An SDK that streams its payload sends an empty one with a chunked
    # Transfer-Encoding, no Content-Length and a decoded length of 0, which is
    # the length S3 asks of a request in this form. The object is stored, and
    # its checksum is the empty payload's.
    bucket = get_new_bucket()
    client = get_client()
    signer = _get_s3sigv4_signer()
    signer.payload = lambda request: 'STREAMING-UNSIGNED-PAYLOAD-TRAILER'

    def put(target, crc32):
        req = AWSRequest(method='PUT', url=get_config_endpoint() + '/' + bucket + '/' + target,
                         headers={'Content-Encoding': 'aws-chunked',
                                  'X-Amz-Decoded-Content-Length': '0',
                                  'X-Amz-Sdk-Checksum-Algorithm': 'CRC32',
                                  'X-Amz-Trailer': 'x-amz-checksum-crc32'})
        signer.add_auth(req)
        # requests sends an iterator with a chunked transfer encoding
        body = iter([('0\r\nx-amz-checksum-crc32:' + crc32 + '\r\n\r\n').encode()])
        resp = requests.put(req.url, headers=dict(req.headers), data=body, verify=get_config_ssl_verify())
        code = ET.fromstring(resp.content).findtext('Code') if resp.content else None
        return resp.status_code, code

    assert put('key', 'AAAAAA==') == (200, None)
    response = client.get_object(Bucket=bucket, Key='key')
    assert response['ContentLength'] == 0
    assert response['Body'].read() == b''
    assert put('wrong', 'DUoRhQ==') == (400, 'BadDigest')

    upload_id = client.create_multipart_upload(Bucket=bucket, Key='mp')['UploadId']
    assert put('mp?partNumber=1&uploadId=' + upload_id, 'AAAAAA==') == (200, None)
    parts = client.list_parts(Bucket=bucket, Key='mp', UploadId=upload_id)['Parts']
    assert [(p['PartNumber'], p['Size']) for p in parts] == [(1, 0)]

@pytest.mark.checksum
@pytest.mark.fails_on_rgw
def test_trailer_list_repeated_header_refused_on_every_route():
    # A request that sends the X-Amz-Trailer header twice is refused and nothing
    # is stored, whether it is anonymous, signs its payload's hash or leaves the
    # payload unsigned. The same request with the header once is served, though
    # its body carries no trailer. RGW reads the last header and answers 200.
    bucket = get_new_bucket()
    client = get_client()
    client.put_bucket_acl(Bucket=bucket, ACL='public-read-write')
    scheme, host, port = _x38_host_port()

    def signed(key, payload):
        signer = _get_s3sigv4_signer()
        signer.payload = lambda request: payload
        req = AWSRequest(method='PUT', url=get_config_endpoint() + '/' + bucket + '/' + key, data=b'bar',
                         headers={'X-Amz-Trailer': 'x-amz-meta-note'})
        signer.add_auth(req)
        return req.headers.items()

    def put(key, headers, extra):
        # http.client sends a repeated header, which requests cannot
        if scheme == 'https':
            import ssl
            ctx = None if get_config_ssl_verify() else ssl._create_unverified_context()
            conn = http.client.HTTPSConnection(host, port, context=ctx)
        else:
            conn = http.client.HTTPConnection(host, port)
        try:
            conn.putrequest('PUT', '/' + bucket + '/' + key, skip_accept_encoding=True)
            for value in extra:
                conn.putheader('X-Amz-Trailer', value)
            for k, v in headers:
                if k.lower() != 'content-length':
                    conn.putheader(k, v)
            conn.putheader('Content-Length', '3')
            conn.endheaders(b'bar')
            resp = conn.getresponse()
            content = resp.read()
        finally:
            conn.close()
        return resp.status, ET.fromstring(content).findtext('Code') if content else None

    routes = {
        'anonymous': lambda key: [('X-Amz-Trailer', 'x-amz-meta-note')],
        'one-chunk': lambda key: signed(key, 'fcde2b2edba56bf408601fb721fe9b5c338d10ee429ea04fae5511b68fbf8fb9'),
        'unsigned-payload': lambda key: signed(key, 'UNSIGNED-PAYLOAD'),
    }
    answers = {}
    for route, headers in routes.items():
        assert put('once-' + route, headers('once-' + route), []) == (200, None)
        answers[route] = put('twice-' + route, headers('twice-' + route), ['x-amz-checksum-crc32'])
    assert answers == {route: (400, 'InvalidArgument') for route in routes}
    # the listing, as the anonymous user's object is not the bucket owner's to read
    stored = {o['Key']: o['Size'] for o in client.list_objects(Bucket=bucket)['Contents']}
    assert stored == {'once-' + route: 3 for route in routes}

@pytest.mark.checksum
@pytest.mark.fails_on_rgw
def test_trailer_list_repeated_header_never_drops_a_checksum():
    # The trailer of this upload holds a wrong checksum, which an X-Amz-Trailer
    # header names. A second one that names another trailer must not hide it: a
    # gateway that reads the last header alone stores the object, its checksum
    # never compared, as RGW does.
    bucket = get_new_bucket()
    client = get_client()
    scheme, host, port = _x38_host_port()

    def put(key, crc32, lists):
        signer = _get_s3sigv4_signer()
        signer.payload = lambda request: 'STREAMING-UNSIGNED-PAYLOAD-TRAILER'
        req = AWSRequest(method='PUT', url=get_config_endpoint() + '/' + bucket + '/' + key,
                         headers={'Content-Encoding': 'aws-chunked',
                                  'X-Amz-Decoded-Content-Length': '3',
                                  'X-Amz-Sdk-Checksum-Algorithm': 'CRC32',
                                  'X-Amz-Trailer': lists[-1]})
        signer.add_auth(req)
        body = ('3\r\nbar\r\n0\r\nx-amz-checksum-crc32:' + crc32 + '\r\n\r\n').encode()
        # http.client sends a repeated header, which requests cannot
        if scheme == 'https':
            import ssl
            ctx = None if get_config_ssl_verify() else ssl._create_unverified_context()
            conn = http.client.HTTPSConnection(host, port, context=ctx)
        else:
            conn = http.client.HTTPConnection(host, port)
        try:
            conn.putrequest('PUT', '/' + bucket + '/' + key, skip_accept_encoding=True)
            for value in lists[:-1]:
                conn.putheader('X-Amz-Trailer', value)
            for k, v in req.headers.items():
                if k.lower() != 'content-length':
                    conn.putheader(k, v)
            conn.putheader('Content-Length', str(len(body)))
            conn.endheaders(body)
            resp = conn.getresponse()
            resp.read()
        finally:
            conn.close()
        return resp.status

    assert put('right', 'dv+Mqg==', ['x-amz-checksum-crc32']) == 200
    assert client.get_object(Bucket=bucket, Key='right')['Body'].read() == b'bar'
    assert put('wrong', 'DUoRhQ==', ['x-amz-checksum-crc32', 'x-amz-meta-note']) == 400
    assert [o['Key'] for o in client.list_objects(Bucket=bucket)['Contents']] == ['right']

@pytest.mark.fails_on_rgw
def test_sigv4_chunked_upload_longer_than_its_decoded_length_refused():
    # The chunks of each request carry more than its decoded length says. A
    # gateway that stores what the length holds and answers 200 has lost the
    # rest of what the client sent, as RGW does.
    bucket = get_new_bucket()
    client = get_client()
    signer = _get_s3sigv4_signer()
    signer.payload = lambda request: 'STREAMING-UNSIGNED-PAYLOAD-TRAILER'

    def put(target, length, body):
        req = AWSRequest(method='PUT', url=get_config_endpoint() + '/' + bucket + '/' + target,
                         headers={'Content-Encoding': 'aws-chunked',
                                  'X-Amz-Decoded-Content-Length': str(length),
                                  'X-Amz-Trailer': 'x-amz-meta-note'})
        signer.add_auth(req)
        # requests sends an iterator with a chunked transfer encoding
        return requests.put(req.url, headers=dict(req.headers), data=iter([body]), verify=get_config_ssl_verify()).status_code

    in_one = b'b\r\nhello world\r\n0\r\nx-amz-meta-note:n\r\n\r\n'
    in_two = b'5\r\nhello\r\n6\r\n world\r\n0\r\nx-amz-meta-note:n\r\n\r\n'
    assert put('whole', 11, in_two) == 200
    assert client.get_object(Bucket=bucket, Key='whole')['Body'].read() == b'hello world'

    upload_id = client.create_multipart_upload(Bucket=bucket, Key='mp')['UploadId']
    answers = {}
    for name, body in {'one chunk': in_one, 'two chunks': in_two}.items():
        for length in [0, 5, 10]:
            answers[name, length, 'object'] = put('cut', length, body)
            answers[name, length, 'part'] = put('mp?partNumber=1&uploadId=' + upload_id, length, body)
    assert answers == {k: 400 for k in answers}
    assert [o['Key'] for o in client.list_objects(Bucket=bucket)['Contents']] == ['whole']
    assert 'Parts' not in client.list_parts(Bucket=bucket, Key='mp', UploadId=upload_id)
