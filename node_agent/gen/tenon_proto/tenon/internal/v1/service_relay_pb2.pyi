from node_agent.gen.tenon_proto.tenon.node.v1 import service_proxy_pb2 as _service_proxy_pb2
from node_agent.gen.tenon_proto.tenon.options.v1 import options_pb2 as _options_pb2
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class RelayFrame(_message.Message):
    __slots__ = ("target_gateway_id", "node_uuid", "owner_token", "conn_epoch", "hop", "frame")
    TARGET_GATEWAY_ID_FIELD_NUMBER: _ClassVar[int]
    NODE_UUID_FIELD_NUMBER: _ClassVar[int]
    OWNER_TOKEN_FIELD_NUMBER: _ClassVar[int]
    CONN_EPOCH_FIELD_NUMBER: _ClassVar[int]
    HOP_FIELD_NUMBER: _ClassVar[int]
    FRAME_FIELD_NUMBER: _ClassVar[int]
    target_gateway_id: str
    node_uuid: str
    owner_token: str
    conn_epoch: str
    hop: int
    frame: _service_proxy_pb2.Frame
    def __init__(self, target_gateway_id: _Optional[str] = ..., node_uuid: _Optional[str] = ..., owner_token: _Optional[str] = ..., conn_epoch: _Optional[str] = ..., hop: _Optional[int] = ..., frame: _Optional[_Union[_service_proxy_pb2.Frame, _Mapping]] = ...) -> None: ...
